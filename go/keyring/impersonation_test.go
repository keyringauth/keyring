package keyring_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// Signing in as another user and coming back, as the Rust crate's
// tests/it/impersonation.rs and tests/it/impersonation_api.rs have it: someone
// whose name starts with "Admin" may impersonate anyone whose name doesn't,
// as the gate says.

// gate is the application's say in who may impersonate whom, which a test
// can change: allow, deny, or panic.
type gate struct {
	mu   sync.Mutex
	mode string
}

func (g *gate) set(mode string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.mode = mode
}

func (g *gate) allows(_ context.Context, impersonator, user *user) bool {
	g.mu.Lock()
	mode := g.mode
	g.mu.Unlock()
	switch mode {
	case "deny":
		return false
	case "panic":
		panic("the gate fell over")
	}

	return strings.HasPrefix(impersonator.Name, "Admin") && !strings.HasPrefix(user.Name, "Admin")
}

// impersonation is Keyring with impersonation on, its gate, and password
// changes, for a user changing theirs elsewhere.
func impersonation(say *gate, configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	k := passwords(passwordAction{}, append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Features.Impersonation = true
		cfg.Features.ManageAuthenticators = true
	}}, configure...)...)
	if say != nil {
		k.AllowImpersonationWhen(say.allows)
	}

	return k
}

// impersonatingApp is the tests' application: steppingUp's routes, with an
// admin's sign in (POST /admin-in?totp=&remember=), the banner (GET
// /banner), a page behind RequireEnrollment (GET /enrolled), and the
// application's own start, stop and say (under /own).
func impersonatingApp(t testing.TB, k *keyring.Keyring[user], options ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	return steppingUpWith(t, k, options, func(route *routing.Router) {
		route.Post("/admin-in", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "admin@example.test")
			if err != nil {
				return web.Fail(err)
			}
			signIn := keyring.SignInProvingForTest[user]
			if r.URL.Query().Get("remember") != "" {
				signIn = keyring.SignInRememberedProvingForTest[user]
			}
			if err := signIn(r, found, r.URL.Query().Get("totp")); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
		route.Get("/banner", func(r *web.Request) *web.Response {
			k := keyring.From[user](r)
			impersonator, err := k.Impersonator(r)
			if err != nil {
				return web.Fail(err)
			}
			var id any
			if impersonator != nil {
				id = impersonator.ID
			}

			return web.JSON(map[string]any{"active": k.Impersonating(r), "impersonator": id, "banner": k.Impersonation(r)})
		})
		route.Get("/enrolled", noContent).Middleware(keyring.RequireEnrollment[user]{})
		route.Post("/own/sign-out", func(r *web.Request) *web.Response {
			if err := auth.Logout(r); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		}).Name("own.sign-out")
		route.Match([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, "/own/sign-out-by-method", func(r *web.Request) *web.Response {
			if err := auth.Logout(r); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		}).Name("own.sign-out-by-method")
		route.Post("/own/impersonate/{user}", ownImpersonation)
		route.Post("/own/impersonate-unregistered/{user}", func(r *web.Request) *web.Response {
			r.Session().Forget("keyring.session")

			return ownImpersonation(r)
		})
		route.Delete("/own/impersonation", func(r *web.Request) *web.Response {
			k := keyring.From[user](r)
			if !k.Impersonating(r) {
				return web.JSON(map[string]any{"back": "already"})
			}
			back, err := k.StopImpersonating(r)
			if err != nil {
				return web.Fail(err)
			}
			var id any
			if back != nil {
				id = back.ID
			}

			return web.JSON(map[string]any{"back": id})
		})
		route.Delete("/own/impersonation-regardless", func(r *web.Request) *web.Response {
			_, err := keyring.From[user](r).StopImpersonating(r)
			if err != nil {
				return web.JSON(map[string]any{"error": err.Error()}).WithStatus(500)
			}

			return web.NoContent()
		})
		route.Get("/own/refusal/{user}", func(r *web.Request) *web.Response {
			k := keyring.From[user](r)
			found, err := k.FindUserForTest(r, r.PathValue("user"))
			if err != nil {
				return web.Fail(err)
			}
			refusal, err := k.ImpersonationRefusal(r, auth.User[user](r), found)
			if err != nil {
				return web.Fail(err)
			}
			var said any
			if refusal != "" {
				said = refusal
			}

			return web.JSON(map[string]any{"refusal": said, "allows": k.AllowsImpersonation(r, auth.User[user](r), found)})
		})
		// The application's own start answering a refusal with web.Fail, as
		// the error answers itself, having flashed a note first.
		route.Post("/own/impersonate-plainly/{user}", func(r *web.Request) *web.Response {
			k := keyring.From[user](r)
			found, err := k.FindUserForTest(r, r.PathValue("user"))
			if err != nil || found == nil {
				return web.Fail(&web.Error{Status: 404})
			}
			r.Session().Flash("note", "kept for the next page")
			res, err := k.Impersonate(r, found)
			if err != nil {
				return web.Fail(err)
			}
			if res != nil {
				return res
			}

			return web.JSON(map[string]any{"started": found.ID})
		})
		route.Get("/note", func(r *web.Request) *web.Response {
			note, _ := r.Session().Value[string]("note")

			return web.JSON(map[string]any{"note": note})
		})
		// The application's own sign ins and sign outs, of whoever is
		// named.
		route.Post("/own/sign-in-as/{user}", func(r *web.Request) *web.Response {
			k := keyring.From[user](r)
			found, err := k.FindUserForTest(r, r.PathValue("user"))
			if err != nil || found == nil {
				return web.Fail(&web.Error{Status: 404})
			}
			if _, err := k.SignInAs(r, found, []keyring.Proved{keyring.ProvedPassword()}, false); err != nil {
				return web.Fail(err)
			}

			return web.JSON(map[string]any{"signed_in": found.ID})
		})
		route.Post("/own/attempt", func(r *web.Request) *web.Response {
			return answerOrFail(keyring.From[user](r).Attempt(r, "password"))
		})
		route.Post("/own/log-in-as/{user}", func(r *web.Request) *web.Response {
			found, err := keyring.From[user](r).FindUserForTest(r, r.PathValue("user"))
			if err != nil || found == nil {
				return web.Fail(&web.Error{Status: 404})
			}
			if r.URL.Query().Get("logout") != "" {
				if err := auth.Logout(r); err != nil {
					return web.Fail(err)
				}
			}
			if err := auth.Login(r, found, false); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
		route.Post("/own/flush", func(r *web.Request) *web.Response {
			r.Session().Flush()

			return web.NoContent()
		})
		route.Get("/own/allows/{user}", func(r *web.Request) *web.Response {
			found, err := keyring.From[user](r).FindUserForTest(r, r.PathValue("user"))
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(map[string]any{"allows": keyring.From[user](r).AllowsImpersonation(r, auth.User[user](r), found)})
		})
	})
}

// ownImpersonation is the application's own start, behind nothing but the web
// group, answering why Keyring refused.
func ownImpersonation(r *web.Request) *web.Response {
	k := keyring.From[user](r)
	found, err := k.FindUserForTest(r, r.PathValue("user"))
	if err != nil {
		return web.Fail(err)
	}
	if found == nil {
		return web.Fail(&web.Error{Status: 404})
	}
	res, err := k.Impersonate(r, found)
	if refused, ok := errors.AsType[*keyring.ImpersonationRefusedError](err); ok {
		return web.JSON(map[string]any{"refused": refused.Reason}).WithStatus(403)
	}
	if err != nil {
		return web.Fail(err)
	}
	if res != nil {
		return res
	}

	return web.JSON(map[string]any{"started": found.ID})
}

// people are the admin's and the user's IDs, and the admin's
// authenticator app.
type people struct {
	admin, taylor int64
	app           string
}

// admitted adds admin@example.test ("Admin Ada", with an authenticator
// app) and taylor@example.test ("Taylor"), and signs the admin in with
// both factors on a browser of their own.
func admitted(t testing.TB, client *laraveltest.Client, remember bool) (*laraveltest.Client, people) {
	t.Helper()

	var p people
	p.admin = createUser(t, client, "admin@example.test")
	named(t, client, p.admin, "Admin Ada")
	p.taylor = createUser(t, client, "taylor@example.test")
	p.app = addTotp(t, client, p.admin, 30)

	b := browser(client, "Admin's browser")
	path := "/admin-in?totp=" + p.app
	if remember {
		path += "&remember=1"
	}
	b.PostJSON(path, map[string]any{}).AssertNoContent()

	return b, p
}

// named gives a user a name.
func named(t testing.TB, client *laraveltest.Client, id int64, name string) {
	t.Helper()

	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"name": name}); err != nil {
		t.Fatal(err)
	}
}

// started signs the admin in, and has them impersonate taylor.
func started(t testing.TB, client *laraveltest.Client, remember bool) (*laraveltest.Client, people) {
	t.Helper()

	b, p := admitted(t, client, remember)
	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertOK()

	return b, p
}

// listedSessions are the sessions the browser's list shows.
func listedSessions(t testing.TB, b *laraveltest.Client) []map[string]any {
	t.Helper()

	return b.GetJSON("/user/sessions").AssertOK().JSON[struct {
		Sessions []map[string]any `json:"sessions"`
	}]().Sessions
}

// metaOfType are the meta of the entries of one type on one account,
// oldest first.
func metaOfType(t testing.TB, client *laraveltest.Client, id int64, kind string) []map[string]any {
	t.Helper()

	var found []map[string]any
	for _, row := range loggedOf(t, client, kind) {
		if row.AuthenticatableID == nil || *row.AuthenticatableID != id {
			continue
		}
		meta := map[string]any{}
		if row.Meta != nil {
			if err := json.Unmarshal([]byte(*row.Meta), &meta); err != nil {
				t.Fatal(err)
			}
		}
		found = append(found, meta)
	}

	return found
}

// assertBack checks the answer of a request that found the impersonation
// over and went back to the admin.
func assertBack(t testing.TB, res *webtest.Response) {
	t.Helper()

	res.AssertStatus(409).AssertExactJSON(map[string]any{
		"status":   "impersonation-ended",
		"message":  "You're back in your own account.",
		"redirect": site("/dashboard"),
	}).AssertHeader("Clear-Site-Data", `"storage"`)
}

func TestStartingSignsInAsTheUserOnARecordThatProvedNothingAndStoppingComesBack(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := admitted(t, client, false)
	own := sessionRows(t, client)[0]

	res := b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertOK()
	res.AssertExactJSON(map[string]any{
		"status":   "impersonation-started",
		"message":  "You're now signed in as someone else. Stop impersonating to go back to your own account.",
		"redirect": site("/dashboard"),
	}).AssertHeader("Clear-Site-Data", `"storage"`)

	rows := sessionRows(t, client)
	if len(rows) != 2 {
		t.Fatalf("there are %d records, want the admin's and the impersonated one", len(rows))
	}
	byUser := map[string]sessionRow{}
	for _, row := range rows {
		byUser[row.UserID] = row
	}
	impersonated := byUser[itoa(p.taylor)]
	if impersonated.UserID != itoa(p.taylor) || impersonated.Assurance != 0 || impersonated.IP != nil || impersonated.UserAgent != nil ||
		impersonated.DeviceID != nil || impersonated.Remembered || impersonated.ExpiresAt != client.Now().Add(time.Hour).Unix() {
		t.Errorf("the impersonated record is %+v", impersonated)
	}
	if byUser[itoa(p.admin)].RevokedAt != nil {
		t.Error("the admin's own record ended, where it's parked")
	}
	parkedOn, err := db.Table("keyring_sessions").Where("id", "=", impersonated.ID).Value[*string](client.Context(), "impersonator_session")
	if err != nil {
		t.Fatal(err)
	}
	if parkedOn == nil || *parkedOn != own.ID {
		t.Errorf("the impersonated record names %v, want the admin's own %s", parkedOn, own.ID)
	}

	sessions := listedSessions(t, b)
	if len(sessions) != 1 || sessions[0]["impersonated"] != true || sessions[0]["current"] != true {
		t.Fatalf("the impersonating browser lists %v", sessions)
	}
	if name := sessions[0]["impersonator"].(map[string]any)["name"]; name != "Admin Ada" {
		t.Errorf("the impersonator is %v", name)
	}

	b.DeleteJSON("/impersonate").AssertOK().AssertExactJSON(map[string]any{
		"status":   "impersonation-ended",
		"message":  "You're back in your own account.",
		"redirect": site("/dashboard"),
	}).AssertHeader("Clear-Site-Data", `"storage"`)
	back := listedSessions(t, b)
	if len(back) != 1 || back[0]["impersonated"] != false {
		t.Fatalf("back, the browser lists %v", back)
	}

	// Going back moved the admin to a new record, at AAL1, as their second
	// factor has to be proved again.
	rows = sessionRows(t, client)
	open := 0
	for _, row := range rows {
		if row.RevokedAt != nil {
			continue
		}
		open++
		if row.UserID != itoa(p.admin) || row.Origin == nil || *row.Origin != own.ID || row.Assurance != 1 {
			t.Errorf("the open record is %+v", row)
		}
	}
	if len(rows) != 3 || open != 1 {
		t.Errorf("the records are %+v", rows)
	}
	if ended := metaOfType(t, client, p.taylor, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "stopped" || ended[0]["returned"] != true {
		t.Errorf("the user's log has %v", ended)
	}
}

func TestABannerSaysWhoIsImpersonatingAndUntilWhen(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := started(t, client, false)

	res := b.GetJSON("/banner").AssertOK()
	res.AssertExactJSON(map[string]any{
		"active":       true,
		"impersonator": float64(p.admin),
		"banner": map[string]any{
			"impersonator": map[string]any{"id": itoa(p.admin), "name": "Admin Ada"},
			"startedAt":    client.Now().UTC().Format("2006-01-02T15:04:05-07:00"),
			"expiresAt":    client.Now().Add(time.Hour).UTC().Format("2006-01-02T15:04:05-07:00"),
			"stopUrl":      site("/impersonate"),
		},
	})

	b.DeleteJSON("/impersonate").AssertOK()
	b.GetJSON("/banner").AssertExactJSON(map[string]any{"active": false, "impersonator": nil, "banner": nil})
}

func TestItEndsBackToTheAdminOnceTheApplicationNoLongerAllowsIt(t *testing.T) {
	parallel(t)

	say := &gate{}
	client := impersonatingApp(t, impersonation(say))
	b, p := started(t, client, false)

	say.set("deny")

	assertBack(t, b.GetJSON("/user/sessions"))
	if sessions := listedSessions(t, b); sessions[0]["impersonated"] != false {
		t.Errorf("the browser lists %v", sessions)
	}
	if ended := metaOfType(t, client, p.taylor, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "revoked" {
		t.Errorf("the user's log has %v", ended)
	}
}

func TestAGateThatPanicsWhileItRunsCountsAsANo(t *testing.T) {
	say := &gate{}
	var reported []error
	client := impersonatingApp(t, impersonation(say), reportsInto(&reported))
	b, p := started(t, client, false)

	say.set("panic")

	assertBack(t, b.GetJSON("/user/sessions"))
	if ended := metaOfType(t, client, p.taylor, "impersonation_ended"); len(ended) != 1 || ended[0]["returned"] != true {
		t.Errorf("the user's log has %v", ended)
	}
	if !errors.Is(errors.Join(reported...), keyring.ErrImpersonationGatePanickedForTest) {
		t.Errorf("the panic wasn't reported: %v", reported)
	}
}

func TestAGateThatPanicsBeforeItStartsIsAnErrorStartingNothing(t *testing.T) {
	parallel(t)

	say := &gate{}
	client := impersonatingApp(t, impersonation(say))
	b, p := admitted(t, client, false)
	say.set("panic")

	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertStatus(500)

	say.set("")
	if sessions := listedSessions(t, b); sessions[0]["impersonated"] != false {
		t.Errorf("the browser lists %v", sessions)
	}
	if len(loggedOf(t, client, "impersonation_started")) != 0 || len(loggedOf(t, client, "impersonation_refused")) != 0 {
		t.Error("a start that failed was logged")
	}
}

func TestNobodyMayImpersonateUntilTheApplicationSaysWho(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(nil))
	b, p := admitted(t, client, false)

	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{
		"status": "impersonation-refused", "message": "You can't sign in as that user.",
	})
	if refused := metaOfType(t, client, p.admin, "impersonation_refused"); len(refused) != 1 || refused[0]["reason"] != "no_callback" || refused[0]["user"] != itoa(p.taylor) {
		t.Errorf("the admin's log has %v", refused)
	}
}

func TestTheImpersonationRoutesAreOnlyThereWithTheFeatureOn(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Features.Impersonation = false
	}))
	b, p := admitted(t, client, false)

	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertNotFound()
	if status := b.DeleteJSON("/impersonate").Status; status != 404 && status != 405 {
		t.Errorf("DELETE /impersonate answered %d", status)
	}
	b.PostJSON("/own/impersonate/"+itoa(p.taylor), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{"refused": "disabled"})
}

func TestAnIDNobodyHasIsRefusedAsOneThatMayNotBeImpersonated(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := admitted(t, client, false)
	other := createUser(t, client, "admin@second.test")
	named(t, client, other, "Admin Bea")

	want := map[string]any{"status": "impersonation-refused", "message": "You can't sign in as that user."}
	for _, id := range []string{"999999", "abc", itoa(other), itoa(p.admin), "-1", "0"} {
		b.PostJSON("/impersonate/"+id, map[string]any{}).AssertForbidden().AssertExactJSON(want)
	}

	refused := metaOfType(t, client, p.admin, "impersonation_refused")
	want2 := []map[string]any{
		{"reason": "not_found", "user": "999999"},
		{"reason": "not_found", "user": "abc"},
		{"reason": "not_allowed", "user": itoa(other)},
		{"reason": "self", "user": itoa(p.admin)},
		{"reason": "not_found", "user": "-1"},
		{"reason": "not_found", "user": "0"},
	}
	if len(refused) != len(want2) {
		t.Fatalf("the admin's log has %v", refused)
	}
	for i := range want2 {
		if refused[i]["reason"] != want2[i]["reason"] || refused[i]["user"] != want2[i]["user"] {
			t.Errorf("refusal %d is %v, want %v", i, refused[i], want2[i])
		}
	}
	b.GetJSON("/banner").AssertJSONPath("active", false)
}

func TestARefusedStartFromAPageIsA403Page(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, _ := admitted(t, client, false)
	other := createUser(t, client, "admin@second.test")
	named(t, client, other, "Admin Bea")

	res := b.WithHeader("Accept", "text/html").Post("/impersonate/"+itoa(other), nil)
	res.AssertForbidden()
	if body := res.Body; !strings.Contains(body, "You can&#39;t sign in as that user.") && !strings.Contains(body, "You can't sign in as that user.") {
		t.Errorf("the page says %q", body)
	}
	b.GetJSON("/banner").AssertJSONPath("active", false)
}

func TestAPasswordTheAdminChangedMeanwhileSignsOutOnTheWayBack(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := started(t, client, false)
	hashed, err := hash.Make(client.Context(), "another password entirely")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("users").Where("id", "=", p.admin).Update(client.Context(), db.Values{"password": hashed}); err != nil {
		t.Fatal(err)
	}

	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
	if ended := metaOfType(t, client, p.taylor, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "impersonator_session_ended" {
		t.Errorf("the user's log has %v", ended)
	}
}

func TestAUserWhoCanNoLongerBeLoadedSignsOut(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := started(t, client, false)
	if _, err := db.Table("users").Where("id", "=", p.taylor).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}

	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
	// On the admin's account alone: the user is gone.
	if ended := metaOfType(t, client, p.admin, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "lost" {
		t.Errorf("the admin's log has %v", ended)
	}
	// Their parked session ended with it.
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil {
			t.Errorf("record %+v is still open", row)
		}
	}
}

func TestAnAdminAboveAAL1IsSignedOutWhereSessionsEndOnLapse(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Sessions.EndOnLapse = true
	}))
	b, p := started(t, client, false)

	assertSignedOut(t, b.DeleteJSON("/impersonate"))
	ended := metaOfType(t, client, p.taylor, "impersonation_ended")
	if len(ended) != 1 || ended[0]["reason"] != "impersonator_session_ended" || ended[0]["returned"] != false || ended[0]["role"] != "impersonated" {
		t.Errorf("the user's log has %v", ended)
	}
}

func TestAStopFromTheApplicationWithNothingToGoBackToSignsOutAndSaysNobodyCameBack(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Sessions.EndOnLapse = true
	}))
	b, _ := started(t, client, false)

	b.DeleteJSON("/own/impersonation").AssertOK().AssertExactJSON(map[string]any{"back": nil})
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
}

func TestTheAdminsOwnSessionDoesntIdleOutWhileTheyAreBusy(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Impersonation.Lifetime = 3 * time.Hour
		cfg.Sessions.Idle = 30 * time.Minute
	}))
	b, _ := started(t, client, false)

	for range 3 {
		client.Travel(20 * time.Minute)
		b.GetJSON("/user/sessions").AssertOK()
	}

	b.DeleteJSON("/impersonate").AssertOK().AssertJSONPath("status", "impersonation-ended")
}

func TestTheImpersonatedSessionCanBeLeftOutOfTheUsersList(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Impersonation.ShowInSessions = new(false)
	}))
	b, _ := started(t, client, false)
	client.Travel(30 * time.Second)
	own := browser(client, "Taylor's browser")
	signIn(own, "taylor@example.test", password).AssertOK()

	if sessions := listedSessions(t, own); len(sessions) != 1 || sessions[0]["impersonated"] != false {
		t.Errorf("the user lists %v", sessions)
	}
	// The session asking still sees itself.
	if sessions := listedSessions(t, b); len(sessions) != 2 || sessions[0]["impersonated"] == sessions[1]["impersonated"] {
		t.Errorf("the impersonating browser lists %v", sessions)
	}

	// Signing out everywhere else still ends it.
	client.Travel(30 * time.Second)
	own.DeleteJSON("/user/sessions").AssertOK()
	assertBack(t, b.GetJSON("/user/sessions"))
}

func TestTheUserEndingTheSessionFromTheirListSendsTheAdminBack(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := started(t, client, false)
	own := browser(client, "Taylor's browser")
	signIn(own, "taylor@example.test", password).AssertOK()

	var handle string
	for _, session := range listedSessions(t, own) {
		if session["impersonated"] == true {
			handle = session["id"].(string)
		}
	}
	own.DeleteJSON("/user/sessions/" + handle).AssertOK()

	assertBack(t, b.GetJSON("/user/sessions"))
	if ended := metaOfType(t, client, p.taylor, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "revoked" || ended[0]["returned"] != true {
		t.Errorf("the user's log has %v", ended)
	}
}

func TestRunningOutGoesBackToTheAdmin(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := started(t, client, false)

	client.Travel(61 * time.Minute)

	assertBack(t, b.GetJSON("/user/sessions"))
	if ended := metaOfType(t, client, p.taylor, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "expired" || ended[0]["returned"] != true {
		t.Errorf("the user's log has %v", ended)
	}
}

func TestTheUsersRememberTokenIsLeftAloneWhenSigningOutWhileImpersonating(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := started(t, client, false)
	if _, err := db.Table("users").Where("id", "=", p.taylor).Update(client.Context(), db.Values{"remember_token": "tayl0r"}); err != nil {
		t.Fatal(err)
	}

	b.PostJSON("/logout", map[string]any{}).AssertNoContent()

	if token := rememberToken(t, client, p.taylor); token != "tayl0r" {
		t.Errorf("the user's remember token is %v, want it left alone", token)
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
	// Both the impersonated record and the admin's parked one ended.
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil {
			t.Errorf("record %+v is still open", row)
		}
	}
	if ended := metaOfType(t, client, p.admin, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "signed_out" || ended[0]["returned"] != false {
		t.Errorf("the admin's log has %v", ended)
	}
	// Written about the user, so without the admin's address.
	for _, row := range loggedOf(t, client, "signed_out") {
		if row.AuthenticatableID != nil && *row.AuthenticatableID == p.taylor && (row.IP != nil || row.UserAgent != nil) {
			t.Errorf("the user's signed_out entry has the admin's address: %+v", row)
		}
	}
}

func TestSigningOutWhileImpersonatingTakesBackTheRememberCookiesAndChangesNoToken(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := started(t, client, true)
	token := rememberToken(t, client, p.admin)
	if token == "" {
		t.Fatal("the admin has no remember token")
	}

	res := b.PostJSON("/logout", map[string]any{}).AssertNoContent()

	for _, name := range []string{"remember_web", rememberedSession} {
		if set := res.Cookie(name); set == nil || set.MaxAge >= 0 {
			t.Errorf("the %s cookie wasn't taken back: %v", name, set)
		}
	}
	if rememberToken(t, client, p.admin) != token {
		t.Error("the admin's remember token changed")
	}
	if rememberToken(t, client, p.taylor) != "" {
		t.Error("the user was given a remember token")
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
	if ended := metaOfType(t, client, p.taylor, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "signed_out" {
		t.Errorf("the user's log has %v", ended)
	}
}

func TestASignOutThatCantEndTheAdminsSessionStillSignsOutAndChangesTheirToken(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}), withDDL)
	b, p := started(t, client, true)
	token := rememberToken(t, client, p.admin)
	refuseEnding(t, client, "new.user_id = '"+itoa(p.admin)+"' and new.revoked_at is not null")

	b.PostJSON("/logout", map[string]any{}).AssertStatus(500)

	// Signed out all the same, and the cookies that could bring the admin
	// back to the session that's still open no longer can.
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
	if token == "" || rememberToken(t, client, p.admin) == token {
		t.Error("the admin's remember token didn't change")
	}
	// Announced once, as it signed out.
	if ended := metaOfType(t, client, p.taylor, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "signed_out" {
		t.Errorf("the user's log has %v", ended)
	}
}

func TestTheUserChangingTheirPasswordSendsTheAdminBackRemembered(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	admin := createUser(t, client, "admin@example.test")
	named(t, client, admin, "Admin Ada")
	taylor := createUser(t, client, "taylor@example.test")
	app := addTotp(t, client, admin, 30)
	b := browser(client, "Admin's browser")
	held := heldAfter(b.PostJSON("/admin-in?totp="+app+"&remember=1", map[string]any{}).AssertNoContent())
	held.update(b.PostJSON("/impersonate/"+itoa(taylor), map[string]any{}).AssertOK())
	p := people{admin: admin, taylor: taylor, app: app}
	hashed, err := hash.Make(client.Context(), "a brand new password for taylor")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("users").Where("id", "=", p.taylor).Update(client.Context(), db.Values{"password": hashed}); err != nil {
		t.Fatal(err)
	}

	res := b.GetJSON("/user/sessions")
	assertBack(t, res)
	if set := res.Cookie(rememberedSession); set == nil || set.Value == "" {
		t.Error("the admin's remember cookie didn't move with their session")
	}
	// The guard took its cookie back for the user's changed password, but
	// it's the admin's, and stays.
	if set := res.Cookie("remember_web"); set != nil && (set.MaxAge < 0 || set.Value == "") {
		t.Errorf("the admin's remember_web cookie was taken back: %v", set)
	}
	held.update(res)

	sessions := listedSessions(t, b)
	if sessions[0]["impersonated"] != false || sessions[0]["remembered"] != true {
		t.Errorf("the browser lists %v", sessions)
	}
	ended := metaOfType(t, client, p.taylor, "impersonation_ended")
	if len(ended) != 1 || ended[0]["reason"] != "revoked" || ended[0]["returned"] != true || ended[0]["impersonator"] != itoa(p.admin) {
		t.Errorf("the user's log has %v", ended)
	}

	// The browser's session lost, "remember me" brings the admin back.
	lost := lostSession(t, client, held, "Admin's browser")
	if !signedIn(t, lost) {
		t.Fatal("remember me didn't bring the admin back")
	}
	lost.GetJSON("/banner").AssertJSONPath("active", false)
	if sessions := listedSessions(t, lost); len(sessions) != 1 || sessions[0]["current"] != true || sessions[0]["impersonated"] != false {
		t.Errorf("the browser that came back lists %v", sessions)
	}
}

func TestTheApplicationsOwnFreshnessAndLevelAreRefusedWhileImpersonating(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, _ := started(t, client, false)

	for _, path := range []string{"/danger", "/aal2"} {
		b.GetJSON(path).AssertForbidden().AssertExactJSON(map[string]any{
			"status": "impersonating", "message": "You can't do that while you're signed in as someone else.",
		})
	}
	// The impersonated session proved nothing, so even AAL1 is asked of
	// it in vain.
	b.GetJSON("/aal1").AssertForbidden().AssertJSONPath("status", "impersonating")
	b.GetJSON("/user/sessions").AssertOK()
}

func TestEveryChangeToHowTheUserSignsInIsRefusedWhileImpersonating(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := started(t, client, false)

	refused := map[string]any{"status": "impersonating", "message": "You can't do that while you're signed in as someone else."}
	b.PutJSON("/user/password", changing(password, "a brand new password")).AssertForbidden().AssertExactJSON(refused)
	b.DeleteJSON("/user/sessions").AssertForbidden().AssertExactJSON(refused)
	b.PostJSON("/user/authenticators/totp", map[string]any{}).AssertForbidden().AssertExactJSON(refused)
	b.GetJSON("/confirm").AssertForbidden().AssertExactJSON(refused)
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertForbidden().AssertExactJSON(refused)
	b.PostJSON("/change", map[string]any{}).AssertForbidden().AssertExactJSON(refused)
	b.PostJSON("/impersonate/"+itoa(p.admin), map[string]any{}).AssertForbidden().AssertExactJSON(refused)
	b.PostJSON("/own/impersonate/"+itoa(p.taylor), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{"refused": "impersonating"})
}

func TestAHeldUserAndOneWhoHasToEnrollAreLetThroughWhileImpersonated(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.PasswordChangeURL = "/settings/password"
	}))
	b, p := admitted(t, client, false)
	if !hold(t, client, "") {
		t.Fatal("taylor wasn't held")
	}
	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertOK()

	// Neither the hold nor enrolling is the impersonator's to do.
	b.GetJSON("/enrolled").AssertNoContent()
	b.GetJSON("/user/sessions").AssertOK()
}

func TestAStartFromASessionWithNoRecordIsRefusedAsUnregistered(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Impersonation.Middleware = []web.Middleware{}
	}))
	b, p := admitted(t, client, false)

	b.PostJSON("/own/impersonate-unregistered/"+itoa(p.taylor), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{"refused": "unregistered"})
	if refused := metaOfType(t, client, p.admin, "impersonation_refused"); len(refused) != 1 || refused[0]["reason"] != "unregistered" {
		t.Errorf("the admin's log has %v", refused)
	}
}

func TestTheApplicationsOwnRouteStartsAndStops(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := admitted(t, client, false)

	b.PostJSON("/own/impersonate/"+itoa(p.taylor), map[string]any{}).AssertOK().AssertExactJSON(map[string]any{"started": float64(p.taylor)})
	b.GetJSON("/banner").AssertJSONPath("active", true)
	b.DeleteJSON("/own/impersonation").AssertOK().AssertExactJSON(map[string]any{"back": float64(p.admin)})
	b.DeleteJSON("/own/impersonation").AssertOK().AssertExactJSON(map[string]any{"back": "already"})
	b.DeleteJSON("/own/impersonation-regardless").AssertStatus(500).AssertJSONPath("error", "keyring: nobody is being impersonated in this session")
}

func TestTheApplicationsOwnStartAsksWhatTheMiddlewareAsksFirst(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	admin := createUser(t, client, "admin@example.test")
	named(t, client, admin, "Admin Ada")
	taylor := createUser(t, client, "taylor@example.test")

	// The password alone: no second factor to prove.
	b := browser(client, "Admin's browser")
	signIn(b, "admin@example.test", password).AssertOK()
	b.PostJSON("/own/impersonate/"+itoa(taylor), map[string]any{}).AssertForbidden().AssertJSONPath("status", "enroll-first")

	// Both, but too long ago.
	app := addTotp(t, client, admin, 30)
	b2 := browser(client, "Admin's other browser")
	b2.PostJSON("/admin-in?totp="+app, map[string]any{}).AssertNoContent()
	client.Travel(stale)
	assertConfirmRequired(t, b2.PostJSON("/own/impersonate/"+itoa(taylor), map[string]any{}))

	if len(loggedOf(t, client, "impersonation_started")) != 0 {
		t.Error("an impersonation started")
	}
}

func TestStoppingComesBackWithTheSecondFactorToProveAgain(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, _ := started(t, client, false)
	b.DeleteJSON("/impersonate").AssertOK()
	other := createUser(t, client, "jess@example.test")

	b.PostJSON("/impersonate/"+itoa(other), map[string]any{}).AssertStatus(423)
	b.GetJSON("/aal2").AssertStatus(423)
}

func TestAStartThatCantBeLoggedTakesItsRecordBack(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}), withDDL)
	b, p := admitted(t, client, false)
	if _, err := db.Exec(client.Context(), "drop table keyring_events"); err != nil {
		t.Fatal(err)
	}

	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertStatus(500)

	b.GetJSON("/banner").AssertJSONPath("active", false)
	if sessions := listedSessions(t, b); len(sessions) != 1 || sessions[0]["impersonated"] != false {
		t.Errorf("the browser lists %v", sessions)
	}
	for _, row := range sessionRows(t, client) {
		if row.UserID == itoa(p.taylor) && row.RevokedAt == nil {
			t.Errorf("the impersonated record %+v is still open", row)
		}
	}
}

func TestAStartWhoseRecordCantBeSavedLeavesTheAdminWhereTheyWere(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}), withDDL)
	b, p := admitted(t, client, false)
	refuseInserts(t, client, "new.impersonator_id is not null")

	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertStatus(500)

	if sessions := listedSessions(t, b); len(sessions) != 1 || sessions[0]["impersonated"] != false {
		t.Errorf("the browser lists %v", sessions)
	}
	if len(loggedOf(t, client, "impersonation_started")) != 0 {
		t.Error("the start was logged")
	}
}

// refuseInserts has the database refuse to add records the way condition,
// an SQL condition on the new row, picks out.
func refuseInserts(t testing.TB, client *laraveltest.Client, condition string) {
	t.Helper()

	statements := []string{`create function keyring_refuse_inserts() returns trigger as $$
			begin
				if ` + condition + ` then raise exception 'no inserts'; end if;
				return new;
			end
		$$ language plpgsql`,
		`create trigger keyring_refuse_inserts before insert on keyring_sessions
			for each row execute function keyring_refuse_inserts()`,
	}
	if onSQLite() {
		statements = []string{`create trigger keyring_refuse_inserts before insert on keyring_sessions
			when ` + condition + ` begin select raise(abort, 'no inserts'); end`}
	} else if isMySQL(client.Context()) {
		statements = []string{`create trigger keyring_refuse_inserts before insert on keyring_sessions
			for each row begin if ` + condition + ` then signal sqlstate '45000' set message_text = 'no inserts'; end if; end`}
	}
	for _, statement := range statements {
		if _, err := db.Exec(client.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
}

func TestACopyFromBeforeAStartIsRefusedOnceAndTheImpersonationItCantReachEnds(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))
	admin := createUser(t, client, "admin@example.test")
	named(t, client, admin, "Admin Ada")
	taylor := createUser(t, client, "taylor@example.test")
	jess := createUser(t, client, "jess@example.test")
	app := addTotp(t, client, admin, 30)
	b := browser(client, "Admin's browser")
	signedInCookie := b.PostJSON("/admin-in?totp="+app, map[string]any{}).AssertNoContent().Cookie(sessionCookie(client))
	writtenBack := copyOf(t, client, signedInCookie, "Admin's browser")

	b.PostJSON("/impersonate/"+itoa(taylor), map[string]any{}).AssertOK()

	writtenBack.PostJSON("/own/impersonate/"+itoa(jess), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{"refused": "impersonating"})
	if len(metaOfType(t, client, jess, "impersonation_started")) != 0 {
		t.Error("an impersonation of jess started")
	}
	// The impersonation it couldn't reach has ended.
	for _, row := range sessionRows(t, client) {
		if row.UserID == itoa(taylor) && row.RevokedAt == nil {
			t.Errorf("taylor's impersonated record %+v is still open", row)
		}
	}

	// And it isn't locked out after.
	writtenBack.PostJSON("/own/impersonate/"+itoa(jess), map[string]any{}).AssertOK().AssertExactJSON(map[string]any{"started": float64(jess)})
	if refused := metaOfType(t, client, admin, "impersonation_refused"); len(refused) != 1 || refused[0]["reason"] != "impersonating" {
		t.Errorf("the admin's log has %v", refused)
	}
}

func TestACopyThatFindsItOverAfterAStopLeavesItToTheStop(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))
	admin := createUser(t, client, "admin@example.test")
	named(t, client, admin, "Admin Ada")
	taylor := createUser(t, client, "taylor@example.test")
	app := addTotp(t, client, admin, 30)
	b := browser(client, "Admin's browser")
	b.PostJSON("/admin-in?totp="+app+"&remember=1", map[string]any{}).AssertNoContent()
	impersonatingCookie := b.PostJSON("/impersonate/"+itoa(taylor), map[string]any{}).AssertOK().Cookie(sessionCookie(client))
	copied := copyOf(t, client, impersonatingCookie, "Admin's browser")

	b.DeleteJSON("/impersonate").AssertOK()

	// The copy still holds the impersonation, on a record that has ended.
	// Sent just after the stop, its answer could reach the browser after
	// the stop's: it gives it no cookies, and doesn't clear the cache,
	// which Chromium waits on.
	res := copied.GetJSON("/user/sessions")
	res.AssertUnauthorized().AssertJSONPath("status", "signed-out").AssertHeader("Clear-Site-Data", `"storage"`)
	// Nothing of the browser's "remember me" is touched either: the stop's
	// answer is the one that counts.
	for _, name := range []string{sessionCookie(client), "XSRF-TOKEN", rememberedSession} {
		if set := res.Cookie(name); set != nil {
			t.Errorf("the copy's answer set %v", set)
		}
	}
	// Announced and logged once, by the stop, which went back.
	if ended := metaOfType(t, client, taylor, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "stopped" {
		t.Errorf("the user's log has %v", ended)
	}
	if sessions := listedSessions(t, b); sessions[0]["impersonated"] != false {
		t.Errorf("the browser lists %v", sessions)
	}
}

// A browser that never got the stop's answer isn't left on a session that
// keeps ending.
func TestACopySentLongAfterAStopIsSignedOutOnANewSession(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))
	admin := createUser(t, client, "admin@example.test")
	named(t, client, admin, "Admin Ada")
	taylor := createUser(t, client, "taylor@example.test")
	app := addTotp(t, client, admin, 30)
	b := browser(client, "Admin's browser")
	b.PostJSON("/admin-in?totp="+app+"&remember=1", map[string]any{}).AssertNoContent()
	copied := copyOf(t, client, b.PostJSON("/impersonate/"+itoa(taylor), map[string]any{}).AssertOK().Cookie(sessionCookie(client)), "Admin's browser")
	b.DeleteJSON("/impersonate").AssertOK()

	// Past the few minutes the replaced session ID is remembered for, which
	// would start it on a new session before it found the impersonation.
	client.Travel(10 * time.Minute)
	res := copied.GetJSON("/user/sessions")

	assertSignedOut(t, res)
	if res.Cookie(sessionCookie(client)) == nil {
		t.Error("the copy's answer gave the browser no new session")
	}
}

func TestAllowsImpersonationAsksTheSameAsAStart(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := admitted(t, client, false)

	b.GetJSON("/own/allows/"+itoa(p.taylor)).AssertJSONPath("allows", true)
	b.GetJSON("/own/allows/"+itoa(p.admin)).AssertJSONPath("allows", false)
}

func TestAGuestCantStartOne(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	taylor := createUser(t, client, "taylor@example.test")

	browser(client, "Guest").PostJSON("/impersonate/"+itoa(taylor), map[string]any{}).AssertUnauthorized()
}
