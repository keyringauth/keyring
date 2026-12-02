package clock_test

import (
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

// newApp returns an application whose /now answers the time a request
// sees, and reports the time the work after its response sees.
func newApp(t *testing.T, after chan<- time.Time) *laraveltest.Client {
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
				route.Get("/now", func(r *web.Request) *web.Response {
					r.OnFinish(func() { after <- date.Now(r) })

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
