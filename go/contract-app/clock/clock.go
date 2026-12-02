// Package clock is the X-Keyring-Test-Clock header: a request with it runs
// as if it were that many seconds later. See contract/README.md, and the
// PHP contract app's MoveClock middleware, which this mirrors.
package clock

import (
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
// included.
//
// Laravel keeps one clock per application, not one per request, so this
// moves the clock for the whole application while the request runs, and a
// lock keeps two moved requests from overlapping. A request without the
// header that runs at the same time sees the moved clock too. The suite
// sends one request at a time, so that never happens in a contract run.
//
// Work a request hands to r.Background outlives it, and may see the real
// time again.
type MoveClock struct {
	clock appClock
	moved sync.Mutex
}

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
}

// Handle runs a request with the header on the moved clock, refuses one
// whose header isn't a plain whole number of seconds, and runs any other as
// it is.
func (m *MoveClock) Handle(r *web.Request, next web.Next) *web.Response {
	values, ok := r.Header[header]
	if !ok || m.clock == nil {
		return next(r)
	}

	later, ok := seconds(values[0])
	if !ok || len(values) > 1 {
		return web.JSON(map[string]any{
			"message": "The clock header must be a whole number of seconds, 0 to 999999999.",
		}).WithStatus(http.StatusBadRequest)
	}

	m.moved.Lock()
	m.clock.StopAt(time.Now().Add(time.Duration(later) * time.Second))

	// Back to the real time once the request is done: after its response
	// is sent and the work after it has run, which r.OnFinish runs in the
	// order it's given, so this goes last. Deferred, so a handler that
	// panics puts the clock back too.
	defer r.OnFinish(func() {
		m.clock.Run()
		m.moved.Unlock()
	})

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
