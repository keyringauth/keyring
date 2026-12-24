package keyring_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/keyringtest"
)

func sessionsAPIApp(t testing.TB, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *keyring.Keyring[user]) {
	t.Helper()

	k := quick(configure...)
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Web = func(route *routing.Router, _ *config.Config) {
			route.Get("/mine/sessions", func(r *web.Request) *web.Response {
				u := auth.User[user](r)
				sessions, err := keyring.From[user](r).ActiveSessions(r, u)
				if err != nil {
					return web.Fail(err)
				}
				now := date.Now(r)
				out := make([]map[string]any, 0, len(sessions))
				for _, s := range sessions {
					out = append(out, map[string]any{
						"handle":     s.Handle,
						"user_agent": s.UserAgent,
						"remembered": s.Remembered,
						"assurance":  s.Assurance.String(),
						"active":     s.IsActive(now),
					})
				}

				return web.JSON(out)
			})
			route.Get("/mine/sessions/list", func(r *web.Request) *web.Response {
				u := auth.User[user](r)
				listed, err := keyring.From[user](r).ListSessions(r, u)
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(listed)
			})
			route.Get("/mine/sessions/current", func(r *web.Request) *web.Response {
				s, err := keyring.From[user](r).CurrentSession(r)
				if err != nil {
					return web.Fail(err)
				}
				if s == nil {
					return web.JSON(nil)
				}

				return web.JSON(map[string]any{
					"handle":     s.Handle,
					"user_agent": s.UserAgent,
					"remembered": s.Remembered,
					"assurance":  s.Assurance.String(),
					"active":     s.IsActive(date.Now(r)),
				})
			})
			route.Get("/mine/sessions/{handle}", func(r *web.Request) *web.Response {
				u := auth.User[user](r)
				s, err := keyring.From[user](r).FindSession(r, u, r.PathValue("handle"))
				if err != nil {
					return web.Fail(err)
				}
				if s == nil {
					return web.JSON(nil)
				}

				return web.JSON(map[string]any{
					"handle":     s.Handle,
					"user_agent": s.UserAgent,
					"active":     s.IsActive(date.Now(r)),
				})
			})
			route.Get("/mine/sessions/{handle}/still", func(r *web.Request) *web.Response {
				u := auth.User[user](r)
				ok, err := keyring.From[user](r).StillSignedIn(r, u, r.PathValue("handle"))
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(ok)
			})
			route.Delete("/mine/sessions/{handle}", func(r *web.Request) *web.Response {
				u := auth.User[user](r)
				s, err := keyring.From[user](r).FindSession(r, u, r.PathValue("handle"))
				if err != nil {
					return web.Fail(err)
				}
				if s == nil {
					return web.Abort(http.StatusNotFound)
				}
				revoked, err := keyring.From[user](r).RevokeSession(r, u, s)
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(revoked)
			})
			route.Post("/mine/sign-out-everywhere", func(r *web.Request) *web.Response {
				u := auth.User[user](r)
				here, err := keyring.From[user](r).CurrentSession(r)
				if err != nil {
					return web.Fail(err)
				}
				count, err := keyring.From[user](r).SignOutEverywhere(r, u, here)
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(count)
			})
			route.Post("/mine/sign-out-others", func(r *web.Request) *web.Response {
				u := auth.User[user](r)
				count, err := keyring.From[user](r).SignOutOthers(r, u)
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(count)
			})
			route.Post("/mine/sign-out", func(r *web.Request) *web.Response {
				u, err := keyring.From[user](r).SignOut(r, false)
				if err != nil {
					return web.Fail(err)
				}
				if u == nil {
					return web.JSON(nil)
				}

				return web.JSON(u.Email)
			})
			route.Post("/mine/sign-out-here", func(r *web.Request) *web.Response {
				u, err := keyring.From[user](r).SignOut(r, true)
				if err != nil {
					return web.Fail(err)
				}
				if u == nil {
					return web.JSON(nil)
				}

				return web.JSON(u.Email)
			})
			route.Post("/everyone/sign-out", func(r *web.Request) *web.Response {
				if err := keyring.From[user](r).SignOutEveryone(r); err != nil {
					return web.Fail(err)
				}

				return web.JSON(true)
			})
		}
	}))
	client.FreezeSecond()

	return client, k
}

func currentHandle(t testing.TB, b *laraveltest.Client) string {
	t.Helper()

	var body struct {
		Handle string `json:"handle"`
	}
	res := b.GetJSON("/mine/sessions/current").AssertOK()
	if err := json.Unmarshal([]byte(res.Body), &body); err != nil {
		t.Fatal(err)
	}
	if body.Handle == "" {
		t.Fatal("expected a session handle")
	}

	return body.Handle
}

func endReasonsOf(t testing.TB, client *laraveltest.Client) []string {
	t.Helper()

	var reasons []string
	for _, row := range sessionRows(t, client) {
		if row.EndReason != nil {
			reasons = append(reasons, *row.EndReason)
		}
	}
	slices.Sort(reasons)

	return reasons
}

func TestSessionsAPIActiveAndList(t *testing.T) {
	parallel(t)

	client, _ := sessionsAPIApp(t)
	createUser(t, client, "taylor@example.com")
	createUser(t, client, "jess@example.com")

	first := browser(client, "Browser 1")
	signIn(first, "taylor@example.com", password).AssertOK()

	client.Travel(time.Minute)

	second := browser(client, "Browser 2")
	signIn(second, "taylor@example.com", password).AssertOK()

	other := browser(client, "Browser 3")
	signIn(other, "jess@example.com", password).AssertOK()

	// ActiveSessions returns only Taylor's sessions, most recently active first.
	var active []map[string]any
	res := second.GetJSON("/mine/sessions").AssertOK()
	if err := json.Unmarshal([]byte(res.Body), &active); err != nil {
		t.Fatal(err)
	}
	if len(active) != 2 {
		t.Fatalf("expected 2 active sessions, got %d", len(active))
	}
	if active[0]["user_agent"] != "Browser 2" || active[1]["user_agent"] != "Browser 1" {
		t.Fatalf("unexpected session order: %+v", active)
	}
	if active[0]["handle"] != currentHandle(t, second) {
		t.Fatalf("expected first session handle to match CurrentSession")
	}
	if active[0]["assurance"] != "AAL1" || active[0]["active"] != true {
		t.Fatalf("unexpected session metadata: %+v", active[0])
	}

	// ListSessions matches GET /user/sessions exactly.
	listedRes := second.GetJSON("/mine/sessions/list").AssertOK()
	routeRes := second.GetJSON("/user/sessions").AssertOK()
	var listed []map[string]any
	var wrapped struct {
		Sessions []map[string]any `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(listedRes.Body), &listed); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(routeRes.Body), &wrapped); err != nil {
		t.Fatal(err)
	}
	gotListed, _ := json.Marshal(listed)
	gotRoute, _ := json.Marshal(wrapped.Sessions)
	if string(gotListed) != string(gotRoute) {
		t.Fatalf("ListSessions differed from GET /user/sessions:\nlist:  %s\nroute: %s", gotListed, gotRoute)
	}
	if listed[0]["current"] != true || listed[1]["current"] != false {
		t.Fatalf("expected current=true only on second's session: %+v", listed)
	}

	// First browser marks its own session as current.
	firstHandle := currentHandle(t, first)
	var firstListed []map[string]any
	if err := json.Unmarshal([]byte(first.GetJSON("/mine/sessions/list").AssertOK().Body), &firstListed); err != nil {
		t.Fatal(err)
	}
	var currentIDs []string
	for _, s := range firstListed {
		if s["current"] == true {
			currentIDs = append(currentIDs, s["id"].(string))
		}
	}
	if !slices.Equal(currentIDs, []string{firstHandle}) {
		t.Fatalf("expected current=%q, got %v", firstHandle, currentIDs)
	}

	// Guest gets nil from CurrentSession.
	guest := browser(client, "Guest")
	if got := guest.GetJSON("/mine/sessions/current").AssertOK().Body; got != "null\n" && got != "null" {
		t.Fatalf("expected null for guest CurrentSession, got %q", got)
	}
}

func TestSessionsAPIFindAndRevokeOwnership(t *testing.T) {
	parallel(t)

	var mu sync.Mutex
	var ended []keyring.RegisteredSessionEnded
	k := quick()
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.RegisteredSessionEnded) error {
			mu.Lock()
			ended = append(ended, e)
			mu.Unlock()

			return nil
		}))
	}))
	client.FreezeSecond()

	taylorID := createUser(t, client, "taylor@example.com")
	jessID := createUser(t, client, "jess@example.com")
	taylor, err := model.Find[user](client.Context(), taylorID)
	if err != nil {
		t.Fatal(err)
	}
	jess, err := model.Find[user](client.Context(), jessID)
	if err != nil {
		t.Fatal(err)
	}

	first := browser(client, "Browser 1")
	signIn(first, "taylor@example.com", password).AssertOK()
	client.Travel(time.Second)
	second := browser(client, "Browser 2")
	signIn(second, "taylor@example.com", password).AssertOK()
	jessBrowser := browser(client, "Browser 3")
	signIn(jessBrowser, "jess@example.com", password).AssertOK()

	taylorSessions, err := k.ActiveSessions(client.Context(), &taylor)
	if err != nil || len(taylorSessions) != 2 {
		t.Fatalf("expected 2 Taylor sessions, got %d (err=%v)", len(taylorSessions), err)
	}
	target := taylorSessions[1] // Browser 1

	// FindSession finds Taylor's session for Taylor, never for Jess.
	found, err := k.FindSession(client.Context(), &taylor, target.Handle)
	if err != nil || found == nil || found.Handle != target.Handle {
		t.Fatalf("expected FindSession to find target, got %+v (err=%v)", found, err)
	}
	if otherFound, err := k.FindSession(client.Context(), &jess, target.Handle); err != nil || otherFound != nil {
		t.Fatalf("expected nil for Jess looking up Taylor's handle, got %+v (err=%v)", otherFound, err)
	}
	if missing, err := k.FindSession(client.Context(), &taylor, "not-a-handle"); err != nil || missing != nil {
		t.Fatalf("expected nil for unknown handle, got %+v (err=%v)", missing, err)
	}

	// Ownership check: Jess calling RevokeSession with Taylor's RegisteredSession revokes nothing.
	revoked, err := k.RevokeSession(client.Context(), &jess, &target)
	if err != nil {
		t.Fatal(err)
	}
	if revoked {
		t.Fatal("expected Jess's RevokeSession on Taylor's session to return false")
	}
	if !signedIn(t, first) {
		t.Fatal("Taylor's session should still be signed in after Jess tried to revoke it")
	}

	// Nil session is a no-op.
	if revoked, err := k.RevokeSession(client.Context(), &taylor, nil); err != nil || revoked {
		t.Fatalf("expected false, nil for nil session, got %v, %v", revoked, err)
	}

	// Taylor revoking their own session ends it and announces RegisteredSessionEnded once.
	revoked, err = k.RevokeSession(client.Context(), &taylor, &target)
	if err != nil || !revoked {
		t.Fatalf("expected true, nil revoking Taylor's session, got %v, %v", revoked, err)
	}
	if signedIn(t, first) {
		t.Fatal("expected Browser 1 to be signed out")
	}
	if !signedIn(t, second) {
		t.Fatal("expected Browser 2 to stay signed in")
	}
	if !signedIn(t, jessBrowser) {
		t.Fatal("expected Jess's browser to stay signed in")
	}

	// Revoking the same session again returns false and dispatches nothing more.
	revoked, err = k.RevokeSession(client.Context(), &taylor, &target)
	if err != nil || revoked {
		t.Fatalf("expected false, nil on second RevokeSession, got %v, %v", revoked, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(ended) != 1 || ended[0].Reason != "revoked" || ended[0].Handle != target.Handle {
		t.Fatalf("expected 1 RegisteredSessionEnded(revoked), got %+v", ended)
	}
}

func TestSessionsAPIRevokeFollowsMovedSession(t *testing.T) {
	parallel(t)

	client, k := sessionsAPIApp(t)
	id := createUser(t, client, "taylor@example.com")
	u, err := model.Find[user](client.Context(), id)
	if err != nil {
		t.Fatal(err)
	}

	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.com", password).AssertOK()

	// Grab RegisteredSession before a step-up rotates its record ID.
	before, err := k.ActiveSessions(client.Context(), &u)
	if err != nil || len(before) != 1 {
		t.Fatalf("expected 1 session, got %d (err=%v)", len(before), err)
	}

	// Trigger a confirm to rotate the record ID while keeping the same handle.
	b.GetJSON("/confirm").AssertOK()
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	// Revoking with the stale RegisteredSession still follows the move and ends the session.
	revoked, err := k.RevokeSession(client.Context(), &u, &before[0])
	if err != nil || !revoked {
		t.Fatalf("expected RevokeSession to follow moved record, got %v (err=%v)", revoked, err)
	}
	if signedIn(t, b) {
		t.Fatal("expected browser to be signed out after revoking moved record")
	}
}

func TestSessionsAPIStillSignedIn(t *testing.T) {
	parallel(t)

	allowed := true
	k := quick(func(cfg *keyring.Config) {
		cfg.Sessions.Idle = 10 * time.Minute
	}).AllowSignInWhen(func(_ context.Context, _ *user) bool {
		return allowed
	})
	client := newApp(t, k)
	client.FreezeSecond()

	id := createUser(t, client, "taylor@example.com")
	otherID := createUser(t, client, "jess@example.com")
	taylor, _ := model.Find[user](client.Context(), id)
	jess, _ := model.Find[user](client.Context(), otherID)

	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.com", password).AssertOK()

	active, err := k.ActiveSessions(client.Context(), &taylor)
	if err != nil || len(active) != 1 {
		t.Fatalf("expected 1 session, got %d (err=%v)", len(active), err)
	}
	handle := active[0].Handle
	beforeActivity := active[0].LastActivityAt

	client.Travel(2 * time.Minute)

	// StillSignedIn is true and does NOT touch last_activity_at.
	ok, err := k.StillSignedIn(client.Context(), &taylor, handle)
	if err != nil || !ok {
		t.Fatalf("expected StillSignedIn=true, got %v (err=%v)", ok, err)
	}
	after, _ := k.ActiveSessions(client.Context(), &taylor)
	if !after[0].LastActivityAt.Equal(beforeActivity) {
		t.Fatalf("StillSignedIn should not update last_activity_at: before=%v after=%v", beforeActivity, after[0].LastActivityAt)
	}

	// Another user's handle is false.
	if ok, err := k.StillSignedIn(client.Context(), &jess, handle); err != nil || ok {
		t.Fatalf("expected false for another user's handle, got %v (err=%v)", ok, err)
	}

	// Refused by AllowSignInWhen is false.
	allowed = false
	if ok, err := k.StillSignedIn(client.Context(), &taylor, handle); err != nil || ok {
		t.Fatalf("expected false when AllowSignInWhen refuses, got %v (err=%v)", ok, err)
	}
	allowed = true

	// Session registered under a different guard is false.
	if _, err := db.Table("keyring_sessions").Where("user_id", "=", itoa(id)).Update(client.Context(), db.Values{"guard": "admin"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := k.StillSignedIn(client.Context(), &taylor, handle); err != nil || ok {
		t.Fatalf("expected false when session guard mismatches Keyring guard, got %v (err=%v)", ok, err)
	}
	if _, err := db.Table("keyring_sessions").Where("user_id", "=", itoa(id)).Update(client.Context(), db.Values{"guard": "web"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := k.StillSignedIn(client.Context(), &taylor, handle); err != nil || !ok {
		t.Fatalf("expected true after restoring matching guard, got %v (err=%v)", ok, err)
	}

	// Past idle timeout is false.
	client.Travel(11 * time.Minute)
	if ok, err := k.StillSignedIn(client.Context(), &taylor, handle); err != nil || ok {
		t.Fatalf("expected false after idle timeout, got %v (err=%v)", ok, err)
	}
}

func TestSessionsAPISignOutEverywhereAndOthers(t *testing.T) {
	parallel(t)

	var mu sync.Mutex
	var ended []keyring.RegisteredSessionEnded
	var revokedEvents []keyring.SessionsRevoked[user]
	k := quick(func(cfg *keyring.Config) {
		cfg.Features.Devices = true
	})
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners,
			laravel.Listen(func(_ context.Context, e keyring.RegisteredSessionEnded) error {
				mu.Lock()
				ended = append(ended, e)
				mu.Unlock()

				return nil
			}),
			laravel.Listen(func(_ context.Context, e keyring.SessionsRevoked[user]) error {
				mu.Lock()
				revokedEvents = append(revokedEvents, e)
				mu.Unlock()

				return nil
			}),
		)
		options.Routes.Web = func(route *routing.Router, _ *config.Config) {
			route.Post("/mine/sign-out-everywhere", func(r *web.Request) *web.Response {
				u := auth.User[user](r)
				here, err := keyring.From[user](r).CurrentSession(r)
				if err != nil {
					return web.Fail(err)
				}
				count, err := keyring.From[user](r).SignOutEverywhere(r, u, here)
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(count)
			})
			route.Post("/mine/sign-out-others", func(r *web.Request) *web.Response {
				u := auth.User[user](r)
				count, err := keyring.From[user](r).SignOutOthers(r, u)
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(count)
			})
		}
	}))
	client.FreezeSecond()

	id := createUser(t, client, "taylor@example.com")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"remember_token": "before"}); err != nil {
		t.Fatal(err)
	}

	here := browser(client, "Browser 1")
	signIn(here, "taylor@example.com", password).AssertOK()
	elsewhere := browser(client, "Browser 2")
	signIn(elsewhere, "taylor@example.com", password).AssertOK()

	// SignOutEverywhere keeping `here`: ends elsewhere as "revoked", cycles remember token, does NOT dispatch SessionsRevoked.
	var count int
	if err := json.Unmarshal([]byte(here.PostJSON("/mine/sign-out-everywhere", nil).AssertOK().Body), &count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected 1 session ended, got %d", count)
	}
	if !signedIn(t, here) || signedIn(t, elsewhere) {
		t.Fatal("expected here signed in and elsewhere signed out")
	}
	if rememberTokenOf(t, client, "taylor@example.com") == "before" {
		t.Fatal("expected remember token to be cycled")
	}
	if reasons := endReasonsOf(t, client); !slices.Equal(reasons, []string{"revoked"}) {
		t.Fatalf("expected [revoked], got %v", reasons)
	}
	mu.Lock()
	if len(ended) != 1 || len(revokedEvents) != 0 {
		t.Fatalf("expected 1 RegisteredSessionEnded and 0 SessionsRevoked, got %d and %d", len(ended), len(revokedEvents))
	}
	mu.Unlock()

	// Sign in a third browser, then SignOutOthers: ends third as "signed_out_everywhere", rotates session, dispatches SessionsRevoked.
	third := browser(client, "Browser 3")
	signIn(third, "taylor@example.com", password).AssertOK()
	oldCookie := here.GetJSON("/user/sessions").AssertOK().Cookie(sessionCookie(client))

	othersRes := here.PostJSON("/mine/sign-out-others", nil).AssertOK()
	if err := json.Unmarshal([]byte(othersRes.Body), &count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected 1 session ended by SignOutOthers, got %d", count)
	}
	if !signedIn(t, here) || signedIn(t, third) {
		t.Fatal("expected here signed in and third signed out")
	}
	if newCookie := othersRes.Cookie(sessionCookie(client)); newCookie == nil || oldCookie == nil || newCookie.Value == oldCookie.Value {
		t.Fatal("expected SignOutOthers to rotate the session cookie")
	}
	mu.Lock()
	if len(revokedEvents) != 1 || revokedEvents[0].Count != 1 {
		t.Fatalf("expected 1 SessionsRevoked(count=1), got %+v", revokedEvents)
	}
	mu.Unlock()
}

func TestSessionsAPISignOutAndOnlyThisBrowser(t *testing.T) {
	parallel(t)

	var mu sync.Mutex
	var loggedOut []int64
	k := quick()
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.LoggedOut[user]) error {
			mu.Lock()
			loggedOut = append(loggedOut, e.User.ID)
			mu.Unlock()

			return nil
		}))
		options.Routes.Web = func(route *routing.Router, _ *config.Config) {
			route.Post("/mine/sign-out", func(r *web.Request) *web.Response {
				u, err := keyring.From[user](r).SignOut(r, false)
				if err != nil {
					return web.Fail(err)
				}
				if u == nil {
					return web.JSON(nil)
				}

				return web.JSON(u.Email)
			})
			route.Post("/mine/sign-out-here", func(r *web.Request) *web.Response {
				u, err := keyring.From[user](r).SignOut(r, true)
				if err != nil {
					return web.Fail(err)
				}
				if u == nil {
					return web.JSON(nil)
				}

				return web.JSON(u.Email)
			})
		}
	}))
	client.FreezeSecond()

	id := createUser(t, client, "taylor@example.com")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"remember_token": "before"}); err != nil {
		t.Fatal(err)
	}

	b1 := browser(client, "Browser 1")
	signIn(b1, "taylor@example.com", password).AssertOK()
	b2 := browser(client, "Browser 2")
	signIn(b2, "taylor@example.com", password).AssertOK()

	// onlyThisBrowser=true leaves remember_token and other browser intact.
	res := b1.PostJSON("/mine/sign-out-here", nil).AssertOK()
	if got := res.Body; got != "\"taylor@example.com\"\n" && got != "\"taylor@example.com\"" {
		t.Fatalf("expected email response, got %q", got)
	}
	if signedIn(t, b1) {
		t.Fatal("expected b1 signed out")
	}
	if !signedIn(t, b2) {
		t.Fatal("expected b2 to stay signed in")
	}
	if rememberTokenOf(t, client, "taylor@example.com") != "before" {
		t.Fatal("expected remember_token to stay unchanged for onlyThisBrowser=true")
	}

	// onlyThisBrowser=false cycles remember_token.
	b2.PostJSON("/mine/sign-out", nil).AssertOK()
	if signedIn(t, b2) {
		t.Fatal("expected b2 signed out")
	}
	if rememberTokenOf(t, client, "taylor@example.com") == "before" {
		t.Fatal("expected remember_token to cycle for onlyThisBrowser=false")
	}

	// Signing out a guest returns nil without dispatching LoggedOut.
	res = b2.PostJSON("/mine/sign-out", nil).AssertOK()
	if got := res.Body; got != "null\n" && got != "null" {
		t.Fatalf("expected null for guest sign-out, got %q", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(loggedOut, []int64{id, id}) {
		t.Fatalf("expected 2 LoggedOut events for Taylor, got %v", loggedOut)
	}
}

func TestSessionsAPISignOutWhileImpersonating(t *testing.T) {
	parallel(t)

	k := quick(func(cfg *keyring.Config) {
		cfg.Features.Impersonation = true
		cfg.Impersonation.Middleware = []web.Middleware{}
	}).AllowImpersonationWhen(func(_ context.Context, impersonator, target *user) bool {
		return impersonator.Email == "admin@example.com" && target.Email == "taylor@example.com"
	})
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Web = func(route *routing.Router, _ *config.Config) {
			route.Post("/mine/sign-out", func(r *web.Request) *web.Response {
				u, err := keyring.From[user](r).SignOut(r, false)
				if err != nil {
					return web.Fail(err)
				}
				if u == nil {
					return web.JSON(nil)
				}

				return web.JSON(u.Email)
			})
		}
	}))
	client.FreezeSecond()

	adminID := createUser(t, client, "admin@example.com")
	taylorID := createUser(t, client, "taylor@example.com")
	if _, err := db.Table("users").Where("id", "=", taylorID).Update(client.Context(), db.Values{"remember_token": "taylor-token"}); err != nil {
		t.Fatal(err)
	}

	adminBrowser := browser(client, "Admin Browser")
	signIn(adminBrowser, "admin@example.com", password).AssertOK()
	adminBrowser.PostJSON("/impersonate/"+itoa(taylorID), nil).AssertOK()

	// SignOut(r, false) while impersonating signs out only this browser,
	// ends the impersonator's parked session, and leaves Taylor's remember token untouched.
	adminBrowser.PostJSON("/mine/sign-out", nil).AssertOK()

	if signedIn(t, adminBrowser) {
		t.Fatal("expected impersonating browser to be signed out")
	}
	if rememberTokenOf(t, client, "taylor@example.com") != "taylor-token" {
		t.Fatal("expected Taylor's remember token to be left untouched when signing out while impersonating")
	}
	admin, _ := model.Find[user](client.Context(), adminID)
	remaining, err := k.ActiveSessions(client.Context(), &admin)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Fatalf("expected admin's parked session to be ended, got %d active", len(remaining))
	}
}

func TestSessionsAPISignOutEveryone(t *testing.T) {
	parallel(t)

	var everyoneCount atomic.Int32
	k := quick()
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, _ keyring.EveryoneSignedOut) error {
			everyoneCount.Add(1)

			return nil
		}))
	}))
	client.FreezeSecond()

	createUser(t, client, "taylor@example.com")
	createUser(t, client, "jess@example.com")
	b1 := browser(client, "Browser 1")
	signIn(b1, "taylor@example.com", password).AssertOK()
	b2 := browser(client, "Browser 2")
	signIn(b2, "jess@example.com", password).AssertOK()

	if err := k.SignOutEveryone(client.Context()); err != nil {
		t.Fatal(err)
	}

	if signedIn(t, b1) || signedIn(t, b2) {
		t.Fatal("expected every user to be signed out")
	}
	if got := everyoneCount.Load(); got != 1 {
		t.Fatalf("expected 1 EveryoneSignedOut event, got %d", got)
	}
}

func TestSessionsAPIConcurrentRevoke(t *testing.T) {
	parallel(t)

	var announced atomic.Int32
	k := quick()
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, _ keyring.RegisteredSessionEnded) error {
			announced.Add(1)

			return nil
		}))
	}))
	client.FreezeSecond()

	id := createUser(t, client, "taylor@example.com")
	u, _ := model.Find[user](client.Context(), id)
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.com", password).AssertOK()

	sessions, err := k.ActiveSessions(client.Context(), &u)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("expected 1 session, got %d (err=%v)", len(sessions), err)
	}

	const workers = 6
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			revoked, err := k.RevokeSession(client.Context(), &u, &sessions[0])
			if err != nil {
				t.Errorf("RevokeSession failed: %v", err)

				return
			}
			if revoked {
				wins.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := wins.Load(); got != 1 {
		t.Fatalf("expected exactly 1 concurrent RevokeSession to succeed, got %d", got)
	}
	if got := announced.Load(); got != 1 {
		t.Fatalf("expected exactly 1 RegisteredSessionEnded announcement, got %d", got)
	}
}

func TestSessionsAPINilGuards(t *testing.T) {
	parallel(t)

	client, k := sessionsAPIApp(t)
	ctx := client.Context()

	if _, err := k.SignOutEverywhere(ctx, nil, nil); err == nil {
		t.Fatal("expected error for nil user in SignOutEverywhere")
	}
	if _, err := k.ActiveSessions(ctx, nil); err == nil {
		t.Fatal("expected error for nil user in ActiveSessions")
	}
	if _, err := k.FindSession(ctx, nil, "abc"); err == nil {
		t.Fatal("expected error for nil user in FindSession")
	}
	if _, err := k.RevokeSession(ctx, nil, nil); err == nil {
		t.Fatal("expected error for nil user in RevokeSession")
	}
	if _, err := k.StillSignedIn(ctx, nil, "abc"); err == nil {
		t.Fatal("expected error for nil user in StillSignedIn")
	}
	if _, err := k.SignOutOthers(nil, nil); err == nil {
		t.Fatal("expected error for nil request/user in SignOutOthers")
	}
	if _, err := k.ListSessions(nil, nil); err == nil {
		t.Fatal("expected error for nil request/user in ListSessions")
	}
	if _, err := k.SignOut(nil, false); err == nil {
		t.Fatal("expected error for nil request in SignOut")
	}
	if s, err := k.CurrentSession(nil); err != nil || s != nil {
		t.Fatalf("expected nil, nil for nil request in CurrentSession, got %v, %v", s, err)
	}

	// Ensure RegisteredSession.IsActive behaves with expired/revoked states.
	_ = keyringtest.New[user](t, client)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	s := keyring.RegisteredSession{ExpiresAt: now.Add(time.Hour)}
	if !s.IsActive(now) {
		t.Fatal("expected active session before expiry")
	}
	if s.IsActive(now.Add(time.Hour)) {
		t.Fatal("expected inactive session at expiry")
	}
	revokedAt := now.Add(-time.Minute)
	s.RevokedAt = &revokedAt
	if s.IsActive(now) {
		t.Fatal("expected revoked session to be inactive")
	}
}

func TestSessionsAPISignOutEverywhereIgnoresOtherUsersExcept(t *testing.T) {
	parallel(t)

	k := quick(func(cfg *keyring.Config) {
		cfg.Features.Devices = true
	})
	client := newApp(t, k)
	client.FreezeSecond()

	taylorID := createUser(t, client, "taylor@example.com")
	jessID := createUser(t, client, "jess@example.com")
	taylor, _ := model.Find[user](client.Context(), taylorID)
	jess, _ := model.Find[user](client.Context(), jessID)

	tb := browser(client, "Taylor Browser")
	signIn(tb, "taylor@example.com", password).AssertOK()
	jb := browser(client, "Jess Browser")
	signIn(jb, "jess@example.com", password).AssertOK()

	jessSessions, err := k.ActiveSessions(client.Context(), &jess)
	if err != nil || len(jessSessions) != 1 {
		t.Fatalf("expected 1 Jess session, got %d (err=%v)", len(jessSessions), err)
	}

	// Passing Jess's session as except for Taylor still signs out all of Taylor's sessions
	// and leaves Jess's session untouched.
	count, err := k.SignOutEverywhere(client.Context(), &taylor, &jessSessions[0])
	if err != nil || count != 1 {
		t.Fatalf("expected 1 Taylor session ended, got %d (err=%v)", count, err)
	}
	if signedIn(t, tb) {
		t.Fatal("expected Taylor to be signed out")
	}
	if !signedIn(t, jb) {
		t.Fatal("expected Jess to stay signed in")
	}
}

func TestSessionsAPISignOutWithoutAuthGuard(t *testing.T) {
	parallel(t)

	k := quick()
	var sessionOnly web.Stack
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
			at := slices.IndexFunc(m.Web, func(mw web.Middleware) bool {
				_, ok := mw.(keyring.AuthenticateSession[user])

				return ok
			})
			if at < 0 {
				t.Fatal("expected AuthenticateSession in web middleware stack")
			}
			sessionOnly = slices.Clone(m.Web[:at])
		}
		options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
			route.Middleware(sessionOnly...).Post("/session-only/sign-out-here", func(r *web.Request) *web.Response {
				u, err := keyring.From[user](r).SignOut(r, true)

				return web.JSON(map[string]any{"user": u != nil, "error": err != nil})
			})
			route.Middleware(sessionOnly...).Post("/session-only/sign-out", func(r *web.Request) *web.Response {
				u, err := keyring.From[user](r).SignOut(r, false)

				return web.JSON(map[string]any{"user": u != nil, "error": err != nil})
			})
		}
	}))
	client.FreezeSecond()

	createUser(t, client, "taylor@example.com")

	// onlyThisBrowser=true on a session-enabled route without auth.Session:
	// must not panic, ends the DB record, and invalidates the session.
	b1 := browser(client, "Browser 1")
	signIn(b1, "taylor@example.com", password).AssertOK()
	var res1 struct {
		User  bool `json:"user"`
		Error bool `json:"error"`
	}
	if err := json.Unmarshal([]byte(b1.PostJSON("/session-only/sign-out-here", nil).AssertOK().Body), &res1); err != nil {
		t.Fatal(err)
	}
	if res1.User || !res1.Error {
		t.Fatalf("expected user=false, error=true (from auth.LogoutCurrentDevice without guard), got %+v", res1)
	}
	if signedIn(t, b1) {
		t.Fatal("expected b1 session to be invalidated")
	}

	// onlyThisBrowser=false on a session-enabled route without auth.Session:
	// must not panic in endWhereMoved, still ends the DB record and invalidates the session.
	b2 := browser(client, "Browser 2")
	signIn(b2, "taylor@example.com", password).AssertOK()
	var res2 struct {
		User  bool `json:"user"`
		Error bool `json:"error"`
	}
	if err := json.Unmarshal([]byte(b2.PostJSON("/session-only/sign-out", nil).AssertOK().Body), &res2); err != nil {
		t.Fatal(err)
	}
	if res2.User || !res2.Error {
		t.Fatalf("expected user=false, error=true (from auth.Logout without guard), got %+v", res2)
	}
	if signedIn(t, b2) {
		t.Fatal("expected b2 session to be invalidated")
	}

	if reasons := endReasonsOf(t, client); !slices.Equal(reasons, []string{"logged_out", "logged_out"}) {
		t.Fatalf("expected both session records ended as logged_out, got %v", reasons)
	}
}
