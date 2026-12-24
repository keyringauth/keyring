package keyring_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// stale is past the 15 minutes a verification counts for.
const stale = 16 * time.Minute

// steppingUp is an application with routes of its own behind Keyring's
// step-up: POST /change behind Config.ChangesMiddleware, as Keyring's own
// routes that change how someone signs in are, GET /danger behind a
// verification from the last 5 minutes, and GET /aal1 and /aal2 behind
// those levels, with more routes of a test's own. The clock is frozen to
// the second.
func steppingUp(t testing.TB, k *keyring.Keyring[user], more ...func(route *routing.Router)) *laraveltest.Client {
	t.Helper()

	return steppingUpWith(t, k, nil, more...)
}

// steppingUpWith is steppingUp with options of a test's own.
func steppingUpWith(t testing.TB, k *keyring.Keyring[user], options []laraveltest.Option, more ...func(route *routing.Router)) *laraveltest.Client {
	t.Helper()

	routes := webRoutes(func(route *routing.Router) {
		route.Middleware(k.Config().ChangesMiddleware...).Post("/change", noContent)
		route.Middleware(keyring.RequireFreshVerification[user]{Within: 5 * time.Minute}).Get("/danger", noContent)
		route.Middleware(keyring.RequireAssurance[user]{Level: keyring.AAL1}).Get("/aal1", noContent)
		route.Middleware(keyring.RequireAssurance[user]{}).Get("/aal2", noContent)
		route.Post("/own-sign-in", ownSignIn)
		route.Post("/sign-in-at-aal2", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := keyring.SignInProvingForTest(r, found, r.URL.Query().Get("totp")); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
		route.Post("/sign-in-with-password", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := keyring.SignInForTest(r, found); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
		route.Get("/password-confirmed-at", func(r *web.Request) *web.Response {
			at, _ := r.Session().Value[int64]("auth.password_confirmed_at")

			return web.JSON(map[string]any{"at": at})
		})
		for _, add := range more {
			add(route)
		}
	})

	client := newApp(t, k, append([]laraveltest.Option{routes}, options...)...)
	client.FreezeSecond()

	return client
}

func noContent(*web.Request) *web.Response {
	return web.NoContent()
}

// ownSignIn signs taylor@example.test in with the application's own
// auth.Login, which Keyring records at no level.
func ownSignIn(r *web.Request) *web.Response {
	found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
	if err != nil {
		return web.Fail(err)
	}
	if err := auth.Login(r, found, false); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}

// assertConfirmRequired checks the 423 a JSON request that needs a confirm
// gets.
func assertConfirmRequired(t testing.TB, res *webtest.Response) {
	t.Helper()

	res.AssertStatus(423).AssertExactJSON(map[string]any{
		"message":  "Please confirm it's you to continue.",
		"page":     "confirm",
		"redirect": site("/confirm"),
	})
}

// signedInBrowserWithPasswordAlone is a browser signed in as
// taylor@example.test with the password alone, whatever else the account
// has.
func signedInBrowserWithPasswordAlone(t testing.TB, client *laraveltest.Client) *laraveltest.Client {
	t.Helper()

	b := browser(client, "Browser 1")
	b.PostJSON("/sign-in-with-password", map[string]any{}).AssertNoContent()

	return b
}

// atAAL2 is a browser signed in as taylor@example.test with the password
// and the authenticator app, and the app's ID.
func atAAL2(t testing.TB, client *laraveltest.Client, id int64) (*laraveltest.Client, string) {
	t.Helper()

	app := addTotp(t, client, id, 30)
	b := browser(client, "Browser 1")
	b.PostJSON("/sign-in-at-aal2?totp="+app, map[string]any{}).AssertNoContent()

	return b, app
}

func TestAVerificationCountsFor15MinutesAndNoLonger(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	client.Travel(14 * time.Minute)
	// Using the session doesn't move the window on.
	if !signedIn(t, b) {
		t.Fatal("the browser was signed out")
	}
	b.PostJSON("/change", map[string]any{}).AssertNoContent()

	client.Travel(time.Minute)
	b.PostJSON("/change", map[string]any{}).AssertNoContent()

	client.Travel(time.Second)
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
}

func TestConfirmingWithThePasswordLetsTheChangeThrough(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	client.Travel(stale)

	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

	b.GetJSON("/confirm").AssertOK().AssertExactJSON(map[string]any{
		"page": "confirm",
		"props": map[string]any{
			"purpose":        "confirm",
			"factor":         "password",
			"authenticator":  map[string]any{"factor": "password", "id": nil, "name": "Password"},
			"challenge":      []any{},
			"alternatives":   []any{},
			"canTrustDevice": false,
			"expiresAt":      client.Now().Add(10 * time.Minute).UTC().Format("2006-01-02T15:04:05-07:00"),
		},
	})

	b.PostJSON("/confirm/password", map[string]any{"password": wrong}).
		AssertUnprocessable().
		AssertExactJSON(map[string]any{
			"reason":  "invalid_proof",
			"message": "That didn't work. Check it and try again.",
			"errors":  map[string]any{"password": []any{"That didn't work. Check it and try again."}},
		})

	b.PostJSON("/confirm/password", map[string]any{"password": password}).
		AssertOK().
		AssertExactJSON(map[string]any{"status": "authenticated", "redirect": site("")})
	b.PostJSON("/change", map[string]any{}).AssertNoContent()
}

func TestAConfirmGoesBackToThePageItCameFromOnlyOnThisSite(t *testing.T) {
	parallel(t)

	for from, want := range map[string]string{
		// Without a Referer, the root, as Laravel's url('/') writes it.
		"":                    site(""),
		site(""):              site(""),
		site("?tab=security"): site("?tab=security"),
		site("/settings"):     site("/settings"),
		// Starting with the root isn't enough: these are other sites.
		"http://example.com.evil.example/settings": site("/dashboard"),
		"http://example.com@evil.example/settings": site("/dashboard"),
		"http://example.community/settings":        site("/dashboard"),
	} {
		// A test of its own for each, so each app's database transaction
		// ends before the next one starts.
		t.Run(from, func(t *testing.T) {
			client := steppingUp(t, quick())
			createUser(t, client, "taylor@example.test")
			b := signedInBrowser(t, client, "Browser 1")
			client.Travel(stale)

			changing := b
			if from != "" {
				changing = b.From(from)
			}
			assertConfirmRequired(t, changing.PostJSON("/change", map[string]any{}))

			b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK().
				AssertJSONPath("redirect", want)
		})
	}
}

func TestAConfirmMovesTheBrowserToANewSessionAndRecord(t *testing.T) {
	parallel(t)

	// With the cookie driver the session is the cookie, so a copy of it
	// comes back with the record it was on.
	client := steppingUpWith(t, quick(), []laraveltest.Option{laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"})})
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	client.Travel(stale)
	before := b.GetJSON("/user/sessions").AssertOK().JSON[struct {
		Sessions []struct {
			ID string `json:"id"`
		} `json:"sessions"`
	}]().Sessions[0].ID
	copied := b.GetJSON("/confirm").AssertOK().Cookie(sessionCookie(client))
	old := sessionRows(t, client)[0]

	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	// A copy of the session from before the confirm is signed out.
	assertSignedOut(t, copyOf(t, client, copied, "Browser 1").GetJSON("/user/sessions"))

	// The browser carries on, on a new record, under the same handle.
	b.GetJSON("/user/sessions").AssertOK().AssertJSONCount("sessions", 1).AssertJSONPath("sessions.0.id", before)

	type moved struct {
		ID         string  `db:"id"`
		ReplacedBy *string `db:"replaced_by"`
		ReplacedAt *int64  `db:"replaced_at"`
		RevokedAt  *int64  `db:"revoked_at"`
		EndReason  *string `db:"end_reason"`
		Origin     *string `db:"origin"`
	}
	rows, err := db.Select[moved](client.Context(), "select id, replaced_by, replaced_at, revoked_at, end_reason, origin from keyring_sessions")
	if err != nil {
		t.Fatal(err)
	}
	var was, now *moved
	for i := range rows {
		if rows[i].ID == old.ID {
			was = &rows[i]
		} else {
			now = &rows[i]
		}
	}
	if len(rows) != 2 || was == nil || now == nil {
		t.Fatalf("the confirm left %+v, want the old record and a new one", rows)
	}
	at := client.Now().Unix()
	if was.ReplacedBy == nil || *was.ReplacedBy != now.ID || was.ReplacedAt == nil || *was.ReplacedAt != at || was.RevokedAt == nil || *was.RevokedAt != at || was.EndReason != nil {
		t.Errorf("the old record is %+v, want it replaced by the new one and revoked now, with no end reason", *was)
	}
	if now.Origin == nil || *now.Origin != old.ID || now.RevokedAt != nil {
		t.Errorf("the new record is %+v, want it open, started on the old one", *now)
	}

	// The rest is the old record's, the level too: a password again is
	// still AAL1.
	for _, row := range sessionRows(t, client) {
		if row.ID == now.ID && (row.AuthenticatedAt != old.AuthenticatedAt || row.ExpiresAt != old.ExpiresAt || row.Assurance != 1 || *row.UserAgent != *old.UserAgent) {
			t.Errorf("the new record is %+v, want the old one's %+v", row, old)
		}
	}
}

func TestAConfirmIsLoggedWithTheFactorsItCounted(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.GetJSON("/confirm").AssertOK()
	b.PostJSON("/confirm/password", map[string]any{"password": wrong}).AssertUnprocessable()
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	rows := events(t, client)
	assertTypes(t, rows, "signed_in", "factor_failed", "confirmed")
	confirmed := rows[2]
	if confirmed.Severity != "info" || text(confirmed.Meta) != `{"factors":["password"]}` || confirmed.Factor != nil || confirmed.DeviceID != nil {
		t.Errorf("the confirm was logged as %+v", confirmed)
	}
	if text(rows[1].Factor) != "password" {
		t.Errorf("the wrong password was logged as %+v", rows[1])
	}
}

func TestAConfirmMovesLaravelsPasswordConfirmationOn(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/password-confirmed-at").AssertOK().AssertJSONPath("at", float64(0))
	client.Travel(stale)

	b.GetJSON("/confirm").AssertOK()
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	b.GetJSON("/password-confirmed-at").AssertOK().AssertJSONPath("at", float64(client.Now().Unix()))
}

func TestAConfirmRaisesTheLevelOfASessionThatProvedNothing(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	// Signed in by the application itself: Keyring saw nothing proved.
	b.PostJSON("/own-sign-in", map[string]any{}).AssertNoContent()
	b.GetJSON("/aal1").AssertStatus(423)

	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	b.GetJSON("/aal1").AssertNoContent()
	rows := slices.DeleteFunc(sessionRows(t, client), func(row sessionRow) bool { return row.RevokedAt != nil })
	if len(rows) != 1 || rows[0].Assurance != 1 {
		t.Errorf("the open records are %+v, want one at AAL1", rows)
	}
}

func TestAConfirmThatExpiredStartsOverOnTheConfirmPage(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	expired := map[string]any{
		"message":  "Your sign in timed out. Please start again.",
		"errors":   map[string]any{"password": []any{"Your sign in timed out. Please start again."}},
		"page":     "confirm",
		"redirect": site("/confirm"),
		"reason":   "expired",
	}

	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertUnprocessable().AssertExactJSON(expired)

	// One the page began is there for ten minutes.
	b.GetJSON("/confirm").AssertOK()
	client.Travel(10*time.Minute + time.Second)
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertUnprocessable().AssertExactJSON(expired)
}

func TestAConfirmForAnAddressChangedSinceStartsOver(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/confirm").AssertOK()

	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"email": "otwell@example.test"}); err != nil {
		t.Fatal(err)
	}

	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertUnprocessable().
		AssertJSONPath("message", "Your sign in timed out. Please start again.")
}

func TestAGuestHasNothingToConfirm(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	b := browser(client, "Browser 1")

	for _, res := range []*webtest.Response{
		b.GetJSON("/confirm"),
		b.PostJSON("/confirm/password", map[string]any{"password": password}),
		b.PostJSON("/change", map[string]any{}),
		b.GetJSON("/danger"),
		b.GetJSON("/aal1"),
	} {
		res.AssertUnauthorized().AssertExactJSON(map[string]any{"message": "Unauthenticated."})
	}
}

func TestAMissingPasswordIsA422(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/confirm").AssertOK()

	b.PostJSON("/confirm/password", map[string]any{}).AssertUnprocessable().
		AssertJSONPath("errors.password.0", "The password field is required.")
	b.PostJSON("/confirm/password", map[string]any{"password": 12}).AssertUnprocessable().
		AssertJSONPath("errors.password.0", "The password field must be a string.")
}

func TestAFactorTheConfirmPageCantTakeIsA404(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/confirm").AssertOK()

	b.PostJSON("/confirm/nonsense", map[string]any{"code": "123456"}).AssertNotFound()
}

func TestTheConfirmPageForAFactorTheUserHasntGotGoesBackToTheDefault(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.WithoutRedirects().GetJSON("/confirm/totp").AssertRedirect(site("/confirm"))
	b.GetJSON("/confirm/password").AssertOK().AssertJSONPath("props.factor", "password")
}

func TestAPageVisitIsSentToTheConfirmPageAndBack(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	client.Travel(stale)

	b.WithHeader("Accept", "text/html").WithoutRedirects().Get("/danger").AssertRedirect(site("/confirm"))

	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK().
		AssertJSONPath("redirect", site("/danger"))
	b.GetJSON("/danger").AssertNoContent()
}

func TestAJSONRequestGoesBackToThePageItCameFrom(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	client.Travel(stale)

	assertConfirmRequired(t, b.WithHeader("Referer", site("/settings")).PostJSON("/change", map[string]any{}))

	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK().
		AssertJSONPath("redirect", site("/settings"))
}

func TestAnApplicationsOwnRouteCanAskForAWindowOfItsOwn(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	client.Travel(5 * time.Minute)
	b.GetJSON("/danger").AssertNoContent()

	client.Travel(time.Second)
	assertConfirmRequired(t, b.GetJSON("/danger"))
	// Keyring's own go by their own window.
	b.PostJSON("/change", map[string]any{}).AssertNoContent()
}

func TestTurningKeyringsChangesMiddlewareOffLeavesTheApplicationsRoutesAsking(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.ChangesMiddleware = nil
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	client.Travel(stale)

	b.PostJSON("/change", map[string]any{}).AssertNoContent()
	assertConfirmRequired(t, b.GetJSON("/danger"))
}

func TestKeyringsChangesCanAskForALevelInstead(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.ChangesMiddleware = []web.Middleware{keyring.RequireAssurance[user]{Level: keyring.AAL1}}
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	client.Travel(stale)

	b.PostJSON("/change", map[string]any{}).AssertNoContent()
}

func TestWithoutTheSessionAStepUpFailsClosed(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.API = func(route *routing.Router, _ *config.Config) {
			route.Middleware(keyring.RequireFreshVerification[user]{}).Get("/fresh", noContent)
			route.Middleware(keyring.RequireAssurance[user]{}).Get("/aal2", noContent)
		}
	}))

	client.GetJSON("/api/fresh").AssertStatus(500)
	client.GetJSON("/api/aal2").AssertStatus(500)
}

func TestAUserWhoCouldntConfirmIsAskedToSetSomethingUp(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")
	b.PostJSON("/own-sign-in", map[string]any{}).AssertNoContent()

	b.PostJSON("/change", map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{
		"status":  "cannot-confirm",
		"message": "We can't confirm that it's you with the sign-in methods on your account.",
	})
	b.WithHeader("Accept", "text/html").Post("/change", nil).AssertForbidden()
	// Raising a level still asks the user to set something up.
	b.GetJSON("/aal2").AssertForbidden().AssertExactJSON(map[string]any{
		"status":   "enroll-first",
		"message":  "Set up another way to sign in, like an authenticator app or a passkey, before going on.",
		"redirect": nil,
	})
	// Visiting the confirm page has nothing to confirm with either.
	b.GetJSON("/confirm").AssertForbidden().AssertJSONPath("status", "cannot-confirm")
}

func TestAUserWhoCouldntConfirmIsSentToTheEnrollmentPage(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.EnrollmentURL = "/settings/security"
	}))
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")
	b.PostJSON("/own-sign-in", map[string]any{}).AssertNoContent()

	b.PostJSON("/change", map[string]any{}).AssertForbidden().AssertJSONPath("status", "cannot-confirm")
	b.GetJSON("/aal2").AssertForbidden().AssertJSONPath("redirect", "/settings/security")
	b.WithHeader("Accept", "text/html").WithoutRedirects().Get("/aal2").
		AssertRedirect(site("/settings/security")).
		AssertSessionHas("status", "enroll-first")
}

func TestAUserWithAnAuthenticatorAppIsAskedForItAndThePassword(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b, app := atAAL2(t, client, id)
	client.Travel(stale)

	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

	b.GetJSON("/confirm").AssertOK().
		AssertJSONPath("props.factor", "totp").
		AssertJSONPath("props.authenticator", map[string]any{"factor": "totp", "id": app, "name": "Authenticator app"}).
		AssertJSONPath("props.alternatives", []any{map[string]any{"factor": "password", "id": nil, "name": "Password"}})

	// A wrong code is refused on the code field, and the confirm goes on.
	b.PostJSON("/confirm/totp", map[string]any{"code": "123456"}).AssertUnprocessable().
		AssertJSONPath("errors.code.0", "That didn't work. Check it and try again.")

	b.PostJSON("/confirm/password", map[string]any{"password": password}).
		AssertStatus(202).
		AssertExactJSON(map[string]any{"status": "challenge", "page": "confirm", "redirect": site("/confirm")})

	// Halfway is still a 423, and the confirm carries on where it was.
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
	b.GetJSON("/confirm").AssertOK().
		AssertJSONPath("props.factor", "totp").
		AssertJSONPath("props.alternatives", []any{})
}

func TestHalfAConfirmMovesTheBrowserToANewSessionID(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b, _ := atAAL2(t, client, id)
	client.Travel(stale)
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
	before := b.GetJSON("/confirm").AssertOK().Cookie(sessionCookie(client))

	after := b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertStatus(202).Cookie(sessionCookie(client))

	if after == nil || before == nil || after.Value == before.Value {
		t.Error("half a confirm left the session ID as it was")
	}
}

func TestAPasswordReachesAAL1AndNothingMore(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.GetJSON("/aal1").AssertNoContent()
	// Nothing the user has could give AAL2: off to enroll.
	b.GetJSON("/aal2").AssertForbidden().AssertJSONPath("status", "enroll-first")
}

func TestASessionShortOfTheLevelIsAskedForWhatsMissing(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	addTotp(t, client, id, 30)
	// Signed in with the password alone, as before the app was added.
	b := signedInBrowserWithPasswordAlone(t, client)

	assertConfirmRequired(t, b.GetJSON("/aal2"))
	// Building on the password, which still counts: the app alone.
	b.GetJSON("/confirm").AssertOK().
		AssertJSONPath("props.factor", "totp").
		AssertJSONPath("props.alternatives", []any{})
}

func TestASessionAtAAL2GoesThroughAndALevelThatLapsedIsAskedForAgain(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b, _ := atAAL2(t, client, id)

	b.GetJSON("/aal2").AssertNoContent()

	// AAL2 lapses after an hour without a request; AAL1 goes by the
	// session's two.
	client.Travel(time.Hour + time.Second)
	b.GetJSON("/aal1").AssertNoContent()
	assertConfirmRequired(t, b.GetJSON("/aal2"))
}

func TestEachLevelCountsOnItsOwnClock(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Levels.AAL2 = keyring.LevelLimits{Absolute: 2 * time.Hour}
	}))
	id := createUser(t, client, "taylor@example.test")
	b, _ := atAAL2(t, client, id)

	for range 4 {
		client.Travel(30 * time.Minute)
		b.GetJSON("/aal2").AssertNoContent()
	}

	client.Travel(time.Second)
	assertConfirmRequired(t, b.GetJSON("/aal2"))
	b.GetJSON("/aal1").AssertNoContent()
}

func TestAnAuthenticatorTakenOffTheAccountStopsCounting(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b, app := atAAL2(t, client, id)
	b.GetJSON("/aal2").AssertNoContent()

	if _, err := db.Table("keyring_authenticators").Where("id", "=", app).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}

	b.GetJSON("/aal2").AssertForbidden().AssertJSONPath("status", "enroll-first")
	b.GetJSON("/aal1").AssertNoContent()
}

func TestAnotherUsersSessionCountsForNothing(t *testing.T) {
	parallel(t)

	other := &user{}
	client := steppingUp(t, quick(), func(route *routing.Router) {
		route.Middleware(auth.Via(func(*web.Request) (*user, error) { return other, nil }), keyring.RequireFreshVerification[user]{}).
			Get("/as-someone-else", noContent)
	})
	createUser(t, client, "taylor@example.test")
	otherID := createUser(t, client, "otwell@example.test")
	found, err := auth.ModelUsers[user]{}.FindForLogin(client.Context(), "otwell@example.test")
	if err != nil || found == nil || found.ID != otherID {
		t.Fatal(found, err)
	}
	*other = *found
	b := signedInBrowserWithPasswordAlone(t, client)

	// Taylor's password, a moment ago, proves nothing about the user the
	// route found some other way.
	assertConfirmRequired(t, b.GetJSON("/as-someone-else"))
}

// confirmRoutes are routes of a test's own to start a confirm carrying an
// authenticator app (POST /begin-carrying?totp=), and to ask whether a
// confirm is in progress (GET /confirm-stands).
func confirmRoutes(route *routing.Router) {
	route.Post("/begin-carrying", func(r *web.Request) *web.Response {
		if err := keyring.BeginConfirmCarryingForTest(r, auth.User[user](r), r.URL.Query().Get("totp")); err != nil {
			return web.Fail(err)
		}

		return web.NoContent()
	})
	route.Get("/confirm-stands", func(r *web.Request) *web.Response {
		stands, err := keyring.ConfirmStandsForTest(r, auth.User[user](r))
		if err != nil {
			return web.Fail(err)
		}

		return web.JSON(map[string]any{"stands": stands})
	})
}

// confirmStands reports whether the browser has a confirm in progress.
func confirmStands(t testing.TB, b *laraveltest.Client) bool {
	t.Helper()

	return b.GetJSON("/confirm-stands").AssertOK().JSON[map[string]bool]()["stands"]
}

// setPassword gives the user this password.
func setPassword(t testing.TB, client *laraveltest.Client, id int64, to string) {
	t.Helper()

	hashed, err := hash.Make(client.Context(), to)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": hashed}); err != nil {
		t.Fatal(err)
	}
}

func TestEndOnLapseLeavesASessionTheApplicationSignedInItselfAlone(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.EndOnLapse = true
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	b.PostJSON("/own-sign-in", map[string]any{}).AssertNoContent()

	// It proved nothing Keyring saw, and signed in at no level, so there's
	// no level to lapse.
	client.Travel(time.Minute)
	if !signedIn(t, b) {
		t.Error("the application's own sign in ended as if a level had lapsed")
	}
}

func TestAConfirmIsDroppedOnceAnAuthenticatorItCarriedIsRemoved(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(), confirmRoutes)
	id := createUser(t, client, "taylor@example.test")
	b, app := atAAL2(t, client, id)
	b.PostJSON("/begin-carrying?totp="+app, map[string]any{}).AssertNoContent()
	if !confirmStands(t, b) {
		t.Fatal("the confirm doesn't stand")
	}

	if _, err := db.Table("keyring_authenticators").Where("id", "=", app).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}

	if confirmStands(t, b) {
		t.Error("the confirm still stands on an authenticator taken off the account")
	}
}

func TestAConfirmIsForgottenOnceItsDone(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(), confirmRoutes)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	client.Travel(stale)
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	if confirmStands(t, b) {
		t.Error("the confirm is still in progress once done")
	}
	// An answer after it has nothing to count toward.
	b.PostJSON("/confirm/password", map[string]any{"password": password}).
		AssertUnprocessable().
		AssertJSONPath("errors.password.0", "Your sign in timed out. Please start again.")
}

func TestAConfirmWithNothingToConfirmWithIsForgotten(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(), confirmRoutes)
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")
	b.PostJSON("/own-sign-in", map[string]any{}).AssertNoContent()

	b.GetJSON("/confirm").AssertForbidden().AssertJSONPath("status", "cannot-confirm")

	if confirmStands(t, b) {
		t.Error("a confirm with nothing to offer is still in progress")
	}
}

func TestTheConfirmPageCountsWrongAnswersAgainstTheAddressToo(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 100
		cfg.Limits.PerIP = 3
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/confirm").AssertOK()

	for range 3 {
		b.PostJSON("/confirm/password", map[string]any{"password": wrong}).AssertUnprocessable()
	}
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertTooManyRequests()
}

func TestTheConfirmPagesPasswordIsCheckedAsSigningInChecksIt(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id := createUser(t, client, "taylor@example.test")

	// In NFC, whichever form it's typed in.
	setPassword(t, client, id, "café au lait")
	b := signedInBrowserWithPasswordAlone(t, client)
	b.GetJSON("/confirm").AssertOK()
	b.PostJSON("/confirm/password", map[string]any{"password": "café au lait"}).AssertOK()

	// Bcrypt reads 72 bytes: more after them never passes on their start.
	stored := strings.Repeat("correct horse battery staple ", 3)[:72]
	setPassword(t, client, id, stored)
	other := signedInBrowserWithPasswordAlone(t, client)
	other.GetJSON("/confirm").AssertOK()
	other.PostJSON("/confirm/password", map[string]any{"password": stored + "and more"}).AssertUnprocessable()
	other.PostJSON("/confirm/password", map[string]any{"password": stored}).AssertOK()
}

func TestTheEnrollmentPageAskingForAConfirmItCantGetIsA403NotALoop(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.EnrollmentURL = "/settings/security"
	}), func(route *routing.Router) {
		route.Middleware(keyring.RequireAssurance[user]{}).Get("/settings/security", noContent)
	})
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1").WithHeader("Accept", "text/html").WithoutRedirects()
	b.PostJSON("/own-sign-in", map[string]any{}).AssertNoContent()

	// Elsewhere it's on to the enrollment page...
	b.Get("/aal2").AssertRedirect(site("/settings/security"))
	// ...but the enrollment page sending itself there would only loop.
	b.Get("/settings/security").AssertForbidden()
}
