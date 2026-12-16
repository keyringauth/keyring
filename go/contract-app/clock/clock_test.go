package clock_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"app/clock"
)

// hold is what /slow's work after its response waits on: it says it has
// started, then waits to be let go.
type hold struct {
	started chan struct{}
	proceed chan struct{}
}

// newApp returns an application whose /now answers the time a request
// sees, and reports the time the work after its response sees.
func newApp(t *testing.T, after chan<- time.Time) *laraveltest.Client {
	t.Helper()

	return newHeldApp(t, after, hold{})
}

// newHeldApp is newApp with a /slow, whose work after its response is held,
// and a /boom that panics.
func newHeldApp(t *testing.T, after chan<- time.Time, held hold) *laraveltest.Client {
	t.Helper()

	moveClock := &clock.MoveClock{}

	return laraveltest.New(t, laravel.Options{
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Global.Prepend(moveClock)
		},
		Services: func(_ *config.Env, app *laravel.App) any {
			moveClock.Use(app)

			return moveClock
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/boom", func(r *web.Request) *web.Response {
					panic("boom")
				})
				route.Get("/slow", func(r *web.Request) *web.Response {
					r.AfterResponse(func() {
						held.started <- struct{}{}
						<-held.proceed
					})

					return web.JSON(map[string]any{"now": date.Now(r).Unix()})
				})
				route.Get("/now", func(r *web.Request) *web.Response {
					r.AfterResponse(func() { after <- date.Now(r) })

					return web.JSON(map[string]any{"now": date.Now(r).Unix()})
				})
				route.Get("/background", func(r *web.Request) *web.Response {
					r.Background(func(ctx context.Context) error {
						// Long enough for the request's own callbacks to
						// be done.
						time.Sleep(200 * time.Millisecond)
						after <- date.Now(ctx)

						return nil
					})

					return web.JSON(map[string]any{"now": date.Now(r).Unix()})
				})
			},
		},
	})
}

func TestARequestWithTheHeaderRunsThatManySecondsLater(t *testing.T) {
	after := make(chan time.Time, 1)
	client := newApp(t, after)
	later := time.Now().Add(960 * time.Second)

	now := client.WithHeader("X-Keyring-Test-Clock", "960").Get("/now").AssertOK().JSON[map[string]int64]()["now"]

	if diff := now - later.Unix(); diff < -1 || diff > 5 {
		t.Errorf("the request ran at %d, want about %d", now, later.Unix())
	}
	if finished := (<-after).Unix(); finished != now {
		t.Errorf("the work after the response ran at %d, want the request's %d", finished, now)
	}
	if real := client.Now(); real.Sub(time.Now()).Abs() > 5*time.Second {
		t.Errorf("the clock was left at %v, want it back at the real time", real)
	}
}

func TestARequestWithoutTheHeaderRunsAtTheRealTime(t *testing.T) {
	after := make(chan time.Time, 1)
	client := newApp(t, after)

	now := client.Get("/now").AssertOK().JSON[map[string]int64]()["now"]
	<-after

	if diff := now - time.Now().Unix(); diff < -5 || diff > 5 {
		t.Errorf("the request ran at %d, want about now", now)
	}
}

func TestAHeaderThatIsntAWholeNumberOfSecondsIsA400(t *testing.T) {
	client := newApp(t, make(chan time.Time, 1))

	client.WithHeader("X-Keyring-Test-Clock", "960.5").Get("/now").
		AssertBadRequest().
		AssertJSONStructure([]any{"message"})
}

func TestARepeatedHeaderIsA400(t *testing.T) {
	client := newApp(t, make(chan time.Time, 1))

	request := httptest.NewRequest(http.MethodGet, "/now", nil)
	request.Header.Add("X-Keyring-Test-Clock", "1")
	request.Header.Add("X-Keyring-Test-Clock", "2")

	client.Do(request).AssertBadRequest()
}

// within fails the test if work takes more than a few seconds, as a lock
// that was never let go would.
func within(t *testing.T, work func()) {
	t.Helper()

	done := make(chan struct{})
	go func() {
		defer close(done)
		work()
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never finished: the clock's lock wasn't let go")
	}
}

func TestWorkInTheBackgroundSeesTheClockItsRequestSaw(t *testing.T) {
	after := make(chan time.Time, 1)
	client := newApp(t, after)
	later := time.Now().Add(960 * time.Second)

	client.WithHeader("X-Keyring-Test-Clock", "960").Get("/background").AssertOK()

	select {
	case seen := <-after:
		if diff := seen.Unix() - later.Unix(); diff < -1 || diff > 5 {
			t.Errorf("the background work ran at %v, want about %v", seen, later)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the background work never ran")
	}
}

func TestASecondMovedRequestRunsAfterTheFirst(t *testing.T) {
	after := make(chan time.Time, 3)
	client := newApp(t, after)

	within(t, func() {
		client.WithHeader("X-Keyring-Test-Clock", "60").Get("/now").AssertOK()
		client.WithHeader("X-Keyring-Test-Clock", "120").Get("/now").AssertOK()
		client.Get("/now").AssertOK()
	})
}

func TestAPanickingHandlerLeavesTheClockAtTheRealTime(t *testing.T) {
	client := newApp(t, make(chan time.Time, 1))

	within(t, func() {
		client.WithHeader("X-Keyring-Test-Clock", "960").Get("/boom").AssertInternalServerError()
	})

	if real := client.Now(); real.Sub(time.Now()).Abs() > 5*time.Second {
		t.Errorf("the clock was left at %v, want it back at the real time", real)
	}

	within(t, func() {
		client.WithHeader("X-Keyring-Test-Clock", "960").Get("/boom").AssertInternalServerError()
	})
}

func TestARequestWithoutTheHeaderWaitsForAMovedRequestsWorkAfterItsResponse(t *testing.T) {
	held := hold{started: make(chan struct{}), proceed: make(chan struct{})}
	client := newHeldApp(t, make(chan time.Time, 1), held)

	moved := make(chan struct{})
	go func() {
		defer close(moved)
		client.WithHeader("X-Keyring-Test-Clock", "3600").Get("/slow").AssertOK()
	}()
	<-held.started

	plain := make(chan int64, 1)
	go func() {
		plain <- client.Get("/now").AssertOK().JSON[map[string]int64]()["now"]
	}()

	select {
	case <-plain:
		t.Fatal("a request without the header ran while a moved one's work after its response was running")
	case <-time.After(300 * time.Millisecond):
	}

	close(held.proceed)
	<-moved

	select {
	case now := <-plain:
		if diff := now - time.Now().Unix(); diff < -5 || diff > 5 {
			t.Errorf("the request ran at %d, want about now", now)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request without the header never ran")
	}
}

func TestAHeaderWithoutAClockIsA500(t *testing.T) {
	m := &clock.MoveClock{}
	client := laraveltest.New(t, laravel.Options{
		Middleware: func(mw *laravel.Middleware, _ *config.Config) { mw.Global.Prepend(m) },
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/now", func(r *web.Request) *web.Response { return web.JSON(map[string]any{}) })
			},
		},
	})

	client.WithHeader("X-Keyring-Test-Clock", "960").Get("/now").AssertInternalServerError()
	client.WithHeader("X-Keyring-Test-Clock", "x").Get("/now").AssertBadRequest()
	client.Get("/now").AssertOK()
}
