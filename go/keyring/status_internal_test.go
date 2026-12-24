package keyring

import (
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestAStatusOfKeyringsHasItsMessageAndAnyOtherNone(t *testing.T) {
	t.Parallel()

	if message, ok := StatusMessage("authenticator-added"); !ok || message != "Sign-in method added." {
		t.Errorf("authenticator-added is %q (%v)", message, ok)
	}
	if message, ok := StatusMessage("profile-updated"); ok || message != "" {
		t.Errorf("an app's own status is %q (%v)", message, ok)
	}
}

func TestTheResultFlashedWithAStatusIsReadBackOnceDecrypted(t *testing.T) {
	t.Parallel()

	client := laraveltest.New(t, laravel.Options{
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/flash", func(r *web.Request) *web.Response {
				return statusWith(r, "recovery-codes-generated", ordered{{"codes", []string{"abcd-efgh"}}})
			})
			route.Get("/read", func(r *web.Request) *web.Response {
				return web.JSON(map[string]any{"result": FlashedResult(r)})
			})
		}},
	})
	browser := client.NewBrowser().WithoutRedirects()

	browser.Get("/read").AssertOK().AssertExactJSON(map[string]any{"result": nil})
	browser.Get("/flash").AssertFound()
	browser.Get("/read").AssertOK().AssertExactJSON(map[string]any{"result": map[string]any{"codes": []any{"abcd-efgh"}}})
	// Flashed, so it's gone the request after.
	browser.Get("/read").AssertOK().AssertExactJSON(map[string]any{"result": nil})
}
