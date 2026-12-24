// Package clock is the X-Keyring-Test-Clock header: a request with it runs
// as if it were that many seconds later. See contract/README.md, and the
// PHP contract app's MoveClock middleware, which this mirrors.
package clock

import (
	"context"
	"net/http"
	"reflect"
	"sync"
	"time"
	"unsafe"

	laravel "go.laravel.com"
	"go.laravel.com/web"
)

// header is the header a test moves a request's clock with.
const header = "X-Keyring-Test-Clock"

// MoveClock moves the application's clock for a request that asks, and
// puts it back once the request is done, the work after its response
// included, whether in r.AfterResponse or r.Background.
//
// Laravel keeps one clock per application, not one per request, so this
// moves the clock for the whole application while the request runs. A
// read-write lock keeps that from showing: a moved request holds it for
// writing, so it runs alone, and every other request holds it for reading,
// so it never runs while the clock is moved, and waits for a moved request
// that is waiting its turn. Each holds it until the last of its after-response
// callbacks, which Laravel runs once the response is flushed, and then until
// the application's r.Background work is done (up to a few seconds): another
// connection's request can't start in the meantime, and work a request left
// running sees the clock that request saw. That holds up the next request on
// the same connection too, which only matters to a test app.
//
// The lock is let go exactly once, by a sync.Once. The last callback does it,
// and so does a timer a few seconds after the request's context is done, for
// a callback ahead of it that panics, which stops Laravel running the rest.
//
// Use must have been called before the first request with the header, or
// that request is a 500.
type MoveClock struct {
	clock appClock
	// background waits for the application's r.Background work.
	background func(ctx context.Context) error
	lock       sync.RWMutex
}

// release is how long after a request's context is done its lock is let go
// of, if its callbacks haven't done it by then, and how long it waits for
// the application's background work.
const release = 5 * time.Second

// appClock is what MoveClock needs of the application's clock.
type appClock interface {
	StopAt(t time.Time)
	Run()
}

// Use has m move app's clock.
//
// Laravel only lets a test move an application's clock, through
// laraveltest.Client.TravelTo: the clock is the unexported field clock of
// laravel.App, of a type from Laravel's internal packages. So this reaches
// the field with reflect and unsafe, and calls its exported methods through
// appClock. It panics at startup if Laravel no longer has that field, rather
// than letting the header quietly do nothing. Only the contract app does
// this; Keyring itself reads the time as every Laravel package does.
func (m *MoveClock) Use(app *laravel.App) {
	field := reflect.ValueOf(app).Elem().FieldByName("clock")
	if !field.IsValid() {
		panic("clock: laravel.App has no clock field to move: X-Keyring-Test-Clock needs another way to reach the application's clock")
	}

	clock, ok := reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Interface().(appClock)
	if !ok {
		panic("clock: laravel.App's clock can't be stopped and started: X-Keyring-Test-Clock needs another way to move it")
	}

	m.clock = clock
	m.background = app.WaitBackground
}

// Handle runs a request with the header on the moved clock, refuses one
// whose header isn't a plain whole number of seconds, and runs any other as
// it is, while the clock is real.
func (m *MoveClock) Handle(r *web.Request, next web.Next) *web.Response {
	values, moved := r.Header[header]

	later := 0
	if moved {
		var ok bool
		if later, ok = seconds(values[0]); !ok || len(values) > 1 {
			return web.JSON(map[string]any{
				"message": "The clock header must be a whole number of seconds, 0 to 999999999.",
			}).WithStatus(http.StatusBadRequest)
		}

		if m.clock == nil {
			return web.JSON(map[string]any{
				"message": "The contract app has no clock to move: MoveClock.Use wasn't called.",
			}).WithStatus(http.StatusInternalServerError)
		}
	}

	var once sync.Once
	done := func() {
		once.Do(func() {
			if m.background != nil {
				ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), release)
				_ = m.background(ctx)
				cancel()
			}
			if moved {
				m.clock.Run()
				m.lock.Unlock()
			} else {
				m.lock.RUnlock()
			}
		})
	}

	if moved {
		m.lock.Lock()
		m.clock.StopAt(time.Now().Add(time.Duration(later) * time.Second))
	} else {
		m.lock.RLock()
	}

	// Registered last, deferred, so it runs after the handler's own
	// callbacks, and a handler that panics still registers it.
	defer r.AfterResponse(done)

	// If a callback ahead of it panics, Laravel never gets to it, but the
	// request's context is done by then.
	context.AfterFunc(r.Context(), func() { time.AfterFunc(release, done) })

	return next(r)
}

// seconds returns the header's seconds: a plain whole number, 0 to
// 999,999,999, of one to nine digits with no sign, fraction or exponent.
func seconds(value string) (int, bool) {
	if value == "" || len(value) > 9 {
		return 0, false
	}

	n := 0
	for _, c := range []byte(value) {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}

	return n, true
}
