package keyring_test

import (
	"encoding/json"
	"testing"

	"go.laravel.com/crypt"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// tampering is a route that changes one field of the sign in half done in
// the session, as a session store someone else can write to could: the
// field and its JSON value in the query.
func tampering(route *routing.Router) {
	route.Get("/tamper", func(r *web.Request) *web.Response {
		const key = "keyring.attempt.login"
		payload, _ := r.Session().Value[string](key)
		decrypted, err := crypt.DecryptString(r, payload)
		if err != nil {
			return web.Fail(err)
		}
		var kept map[string]json.RawMessage
		if err := json.Unmarshal([]byte(decrypted), &kept); err != nil {
			return web.Fail(err)
		}
		kept[r.URL.Query().Get("field")] = json.RawMessage(r.URL.Query().Get("value"))
		encoded, err := json.Marshal(kept)
		if err != nil {
			return web.Fail(err)
		}
		encrypted, err := crypt.EncryptString(r, string(encoded))
		if err != nil {
			return web.Fail(err)
		}
		r.Session().Put(key, encrypted)

		return web.Text("tampered")
	})
}

func TestAPendingLoginOnlyStandsForItsOwnPurposeAndGuard(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name, field, value string
		stands             bool
	}{
		{"unchanged", "purpose", `"login"`, true},
		{"for a confirm", "purpose", `"confirm"`, false},
		{"under another guard", "guard", `"admin"`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := newApp(t, quick(), webRoutes(tampering))
			client.FreezeSecond()
			userWithApp(t, client, "taylor@example.test")
			b := browser(client, "Browser 1")
			passwordStep(t, b, "taylor@example.test")

			b.Get("/tamper?field=" + c.field + "&value=" + c.value).AssertOK()

			if c.stands {
				b.GetJSON("/login/challenge").AssertOK().AssertJSONPath("page", "challenge")
				answer(b, "totp", code(client, 0)).AssertOK().AssertJSONPath("status", "authenticated")

				return
			}
			b.GetJSON("/login/challenge").AssertUnprocessable().AssertJSONPath("page", "login")
			// Forgotten, so the right code doesn't finish it either.
			answer(b, "totp", code(client, 0)).AssertUnprocessable().AssertJSONPath("page", "login")
		})
	}
}
