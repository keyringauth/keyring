package keyring_test

import (
	"context"
	"strings"
	"testing"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/mailtest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

func TestAppAuthLogoutEndsRecordBeforeHandlerReturns(t *testing.T) {
	parallel(t)

	var recordInHandler string
	var endedInHandler bool
	var endReasonInHandler string

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/app-logout", func(r *web.Request) *web.Response {
			recordInHandler, _ = r.Session().Value[string]("keyring.session")
			if err := auth.Logout(r); err != nil {
				return web.Fail(err)
			}

			// The record must already be ended at dispatch, before the handler returns.
			row, err := db.SelectOne[sessionRow](r, "select id, user_id, user_type, guard, device_id, assurance, ip, user_agent, authenticated_at, last_activity_at, expires_at, revoked_at, remembered, end_reason, announced_at, origin from keyring_sessions where id = ?", recordInHandler)
			if err != nil {
				return web.Fail(err)
			}
			endedInHandler = row.RevokedAt != nil
			if row.EndReason != nil {
				endReasonInHandler = *row.EndReason
			}

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.PostJSON("/app-logout", map[string]any{}).AssertNoContent()

	if recordInHandler == "" {
		t.Fatal("expected a session record before logout")
	}
	if !endedInHandler || endReasonInHandler != "logged_out" {
		t.Errorf("inside handler after auth.Logout: ended=%v reason=%q, want ended=true reason=logged_out", endedInHandler, endReasonInHandler)
	}
}

func TestAppSwitchingUsersInOneRequestEndsPreviousAndRecordsNew(t *testing.T) {
	parallel(t)

	for _, tc := range []struct {
		name       string
		logout     bool
		wantReason string
	}{
		{"logout then login", true, "logged_out"},
		{"direct login over active session", false, "signed_in_again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var newRecordInHandler string
			var authUserIDInHandler int64

			client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
				route.Post("/switch/{email}", func(r *web.Request) *web.Response {
					other, err := auth.ModelUsers[user]{}.FindForLogin(r, r.PathValue("email"))
					if err != nil || other == nil {
						return web.Fail(err)
					}
					if tc.logout {
						if err := auth.Logout(r); err != nil {
							return web.Fail(err)
						}
					}
					if err := auth.Login(r, other, false); err != nil {
						return web.Fail(err)
					}

					newRecordInHandler, _ = r.Session().Value[string]("keyring.session")
					if current := auth.User[user](r); current != nil {
						authUserIDInHandler = current.ID
					}

					return web.NoContent()
				})
				route.Get("/aal1", func(r *web.Request) *web.Response {
					return web.NoContent()
				}).Middleware(keyring.RequireAssurance[user]{Level: keyring.AAL1})
			}))
			first := createUser(t, client, "taylor@example.test")
			second := createUser(t, client, "jess@example.test")
			b := signedInBrowser(t, client, "Browser 1")
			firstRecord := sessionRows(t, client)[0].ID

			b.PostJSON("/switch/jess@example.test", map[string]any{}).AssertNoContent()

			if authUserIDInHandler != second {
				t.Errorf("auth.User inside handler was %d, want %d", authUserIDInHandler, second)
			}
			if newRecordInHandler == "" || newRecordInHandler == firstRecord {
				t.Fatalf("new record inside handler was %q, want a distinct record from %q", newRecordInHandler, firstRecord)
			}
			if got := endReasonOf(t, client, firstRecord); got != tc.wantReason {
				t.Errorf("first user's record (%d) ended as %q, want %q", first, got, tc.wantReason)
			}

			// The new session is open for the second user at AAL0 (previous proofs flushed).
			rows := sessionRows(t, client)
			if len(rows) != 2 {
				t.Fatalf("got %d session rows, want 2", len(rows))
			}
			var open sessionRow
			for _, row := range rows {
				if row.RevokedAt == nil {
					open = row
				}
			}
			if open.ID != newRecordInHandler || open.UserID != itoa(second) || open.Assurance != 0 {
				t.Errorf("open record = %+v, want ID=%q UserID=%d Assurance=0", open, newRecordInHandler, second)
			}
			b.GetJSON("/aal1").AssertStatus(423)
		})
	}
}

func TestAppLogoutCurrentDeviceEndsSessionWithoutAffectingOtherRememberedBrowser(t *testing.T) {
	parallel(t)

	var userNilInHandler bool
	var endedInHandler bool

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/logout-device", func(r *web.Request) *web.Response {
			id, _ := r.Session().Value[string]("keyring.session")
			if err := auth.LogoutCurrentDevice(r); err != nil {
				return web.Fail(err)
			}
			userNilInHandler = auth.User[user](r) == nil
			row, err := db.SelectOne[sessionRow](r, "select id, user_id, user_type, guard, device_id, assurance, ip, user_agent, authenticated_at, last_activity_at, expires_at, revoked_at, remembered, end_reason, announced_at, origin from keyring_sessions where id = ?", id)
			if err != nil {
				return web.Fail(err)
			}
			endedInHandler = row.RevokedAt != nil && row.EndReason != nil && *row.EndReason == "logged_out"

			return web.NoContent()
		})
	}))
	id := createUser(t, client, "taylor@example.test")

	b1 := browser(client, "Browser 1")
	rememberMe(t, b1)
	other := heldAfter(rememberMe(t, browser(client, "Browser 2")))
	tokenBefore := rememberToken(t, client, id)

	res := b1.PostJSON("/logout-device", map[string]any{}).AssertNoContent()

	if !userNilInHandler {
		t.Error("auth.User was still non-nil inside handler after auth.LogoutCurrentDevice")
	}
	if !endedInHandler {
		t.Error("session record was not ended as logged_out inside handler after auth.LogoutCurrentDevice")
	}
	if got := res.Cookie(rememberedSession); got == nil || got.MaxAge >= 0 {
		t.Errorf("remembered_session cookie was %+v, want it taken back", got)
	}
	if rememberToken(t, client, id) != tokenBefore {
		t.Error("user remember_token changed on LogoutCurrentDevice")
	}
	if signedIn(t, b1) {
		t.Error("logged-out browser is still signed in")
	}
	// The other remembered browser still resumes cleanly via remember cookie.
	if !signedIn(t, lostSession(t, client, other, "Browser 2")) {
		t.Error("other remembered browser was signed out by LogoutCurrentDevice")
	}
}

func TestAppLogoutCurrentDeviceCyclesRememberTokenWhenRegistryFails(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/logout-device", func(r *web.Request) *web.Response {
			if err := auth.LogoutCurrentDevice(r); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}))
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	rememberMe(t, b)
	tokenBefore := rememberToken(t, client, id)

	refuseEnding(t, client, "new.revoked_at is not null")

	b.PostJSON("/logout-device", map[string]any{}).AssertNoContent()

	if rememberToken(t, client, id) == tokenBefore {
		t.Error("remember_token was not cycled when ending the record failed on LogoutCurrentDevice")
	}
}

func TestAppLoginWithRememberSetsKeyringRememberCookieAndResumesViaRemember(t *testing.T) {
	parallel(t)

	var viaRememberOnResume bool

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		ownRememberedSignIn(route)
		route.Get("/check-via-remember", func(r *web.Request) *web.Response {
			viaRememberOnResume = auth.ViaRemember(r)

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	res := b.PostJSON("/own-remembered-sign-in", map[string]any{}).AssertNoContent()
	if c := res.Cookie(rememberedSession); c == nil || c.Value == "" || c.MaxAge <= 0 {
		t.Fatalf("expected remembered_session cookie on app auth.Login(remember=true), got %+v", c)
	}
	rows := sessionRows(t, client)
	if len(rows) != 1 || !rows[0].Remembered {
		t.Fatalf("expected 1 remembered session record, got %+v", rows)
	}

	// Losing the session cookie brings the session back via auth.ViaRemember.
	resumed := lostSession(t, client, heldAfter(res), "Browser 1")
	resumed.GetJSON("/check-via-remember").AssertNoContent()
	if !viaRememberOnResume {
		t.Error("expected auth.ViaRemember(r) to be true on remember-cookie resume")
	}
	resumed.GetJSON("/user/sessions").AssertOK().AssertJSONCount("sessions", 1)
}

func TestStopImpersonatingWhenSignedOutClearsAuthUserImmediately(t *testing.T) {
	parallel(t)

	var userNilAfterStop bool
	var parkedID string
	var revokeAt int64

	k := quick(func(cfg *keyring.Config) {
		cfg.Features.Impersonation = true
		cfg.Impersonation.Middleware = []web.Middleware{}
	}).AllowImpersonationWhen(func(context.Context, *user, *user) bool { return true })

	client := newApp(t, k, webRoutes(func(route *routing.Router) {
		route.Delete("/own/stop-check", func(r *web.Request) *web.Response {
			// Revoke the impersonator's parked session inside the handler right
			// before StopImpersonating runs so StopImpersonating signs out.
			if _, err := db.Table("keyring_sessions").Where("id", "=", parkedID).Update(r, db.Values{"revoked_at": revokeAt}); err != nil {
				return web.Fail(err)
			}
			back, err := keyring.From[user](r).StopImpersonating(r)
			if err != nil {
				return web.Fail(err)
			}
			userNilAfterStop = back == nil && auth.User[user](r) == nil

			return web.NoContent()
		})
	}))
	admin := createUser(t, client, "admin@example.test")
	taylor := createUser(t, client, "taylor@example.test")
	b := browser(client, "Admin's browser")
	b.PostJSON("/login", map[string]any{"email": "admin@example.test", "password": password, "remember": true}).AssertOK()
	adminToken := rememberToken(t, client, admin)
	b.PostJSON("/impersonate/"+itoa(taylor), map[string]any{}).AssertOK()

	for _, row := range sessionRows(t, client) {
		if row.UserID == itoa(admin) {
			parkedID = row.ID
		}
	}
	revokeAt = client.Now().Unix()

	b.DeleteJSON("/own/stop-check").AssertNoContent()

	if !userNilAfterStop {
		t.Error("expected auth.User(r) to be nil immediately after StopImpersonating signed out")
	}
	if rememberToken(t, client, admin) != adminToken {
		t.Error("admin remember_token changed when StopImpersonating signed out")
	}
	if rememberToken(t, client, taylor) != "" {
		t.Error("impersonated user remember_token changed when StopImpersonating signed out")
	}
}

type authEventsResetter struct{}

func (authEventsResetter) Reset(ctx context.Context, u *user, input map[string]any) error {
	hashed, err := hash.Make(ctx, input["password"].(string))
	if err != nil {
		return err
	}
	_, err = db.Table("users").Where("id", "=", u.ID).Update(ctx, db.Values{"password": hashed})

	return err
}

func TestKeyringFlowsDispatchLaravelAuthEvents(t *testing.T) {
	parallel(t)

	var (
		registered          []auth.Registered[user]
		verified            []auth.EmailVerified[user]
		loggedIn            []auth.LoggedIn[user]
		userAuthenticated   []auth.UserAuthenticated[user]
		loggedOut           []auth.LoggedOut[user]
		currentDevLoggedOut []auth.CurrentDeviceLoggedOut[user]
		loginFailed         []auth.LoginFailed[user]
		loginThrottled      []auth.LoginThrottled
		resetLinkSent       []auth.PasswordResetLinkSent[user]
		passwordReset       []auth.PasswordReset[user]
	)

	k := registering(registrar{}, func(cfg *keyring.Config) {
		cfg.Registration.RevealTaken = true
		cfg.Features.EmailVerification = true
		cfg.Features.ResetPasswords = true
		cfg.Limits.Forms = 0
		cfg.Limits.PerAccount = 2
		cfg.Limits.PerIP = 100
	}).ResetPasswordsWith(authEventsResetter{})

	client := newApp(t, k,
		listening(&registered),
		listening(&verified),
		listening(&loggedIn),
		listening(&userAuthenticated),
		listening(&loggedOut),
		listening(&currentDevLoggedOut),
		listening(&loginFailed),
		listening(&loginThrottled),
		listening(&resetLinkSent),
		listening(&passwordReset),
	)
	fakeMail := mailtest.New(client)

	// 1. Registration (open with email verification) dispatches auth.Registered and auth.LoggedIn.
	b := browser(client, "Browser 1")
	b.PostJSON("/register", map[string]any{
		"name":                  "Ada",
		"email":                 "ada@example.test",
		"password":              password,
		"password_confirmation": password,
	}).AssertOK()
	if len(registered) != 1 || registered[0].User.Email != "ada@example.test" {
		t.Fatalf("auth.Registered = %+v, want 1 for ada@example.test", registered)
	}
	if len(loggedIn) < 1 || loggedIn[0].User.Email != "ada@example.test" {
		t.Fatalf("auth.LoggedIn = %+v, want login for ada@example.test", loggedIn)
	}

	// 2. Email verification dispatches auth.EmailVerified.
	verifyLink := mailedLink(t, client, fakeMail, "ada@example.test")
	verifyPath := strings.TrimPrefix(verifyLink, "http://example.com")
	query := verifyPath[strings.Index(verifyPath, "?")+1:]
	parts := strings.Split(query, "&")
	body := map[string]any{}
	for _, p := range parts {
		kv := strings.SplitN(p, "=", 2)
		body[kv[0]] = kv[1]
	}
	b.PostJSON(verifyPath[:strings.Index(verifyPath, "?")], body).AssertOK()
	if len(verified) != 1 || verified[0].User.Email != "ada@example.test" {
		t.Fatalf("auth.EmailVerified = %+v, want 1 for ada@example.test", verified)
	}

	// 3. Authenticated request dispatches auth.UserAuthenticated.
	beforeAuth := len(userAuthenticated)
	b.GetJSON("/user/sessions").AssertOK()
	if len(userAuthenticated) <= beforeAuth {
		t.Errorf("expected auth.UserAuthenticated on signed-in request, got %d (was %d)", len(userAuthenticated), beforeAuth)
	}

	// 4. POST /logout dispatches auth.LoggedOut.
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	if len(loggedOut) != 1 || loggedOut[0].User.Email != "ada@example.test" {
		t.Fatalf("auth.LoggedOut = %+v, want 1 for ada@example.test", loggedOut)
	}

	// 5. Revoked session signed out by AuthenticateSession dispatches auth.CurrentDeviceLoggedOut.
	b2 := browser(client, "Browser 2")
	signIn(b2, "ada@example.test", password).AssertOK()
	rows := sessionRows(t, client)
	var openID string
	for _, row := range rows {
		if row.RevokedAt == nil {
			openID = row.ID
		}
	}
	if _, err := db.Table("keyring_sessions").Where("id", "=", openID).Update(client.Context(), db.Values{"revoked_at": client.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	assertSignedOut(t, b2.GetJSON("/user/sessions"))
	if len(currentDevLoggedOut) != 1 || currentDevLoggedOut[0].User.Email != "ada@example.test" {
		t.Fatalf("auth.CurrentDeviceLoggedOut = %+v, want 1 for ada@example.test", currentDevLoggedOut)
	}

	// 6. Failed logins dispatch auth.LoginFailed (known & unknown user), then lockout dispatches auth.LoginThrottled.
	guest := browser(client, "Guest")
	signIn(guest, "nobody@example.test", wrong).AssertUnprocessable()
	signIn(guest, "ada@example.test", wrong).AssertUnprocessable()
	signIn(guest, "ada@example.test", wrong).AssertUnprocessable()
	signIn(guest, "ada@example.test", wrong).AssertStatus(429)

	if len(loginFailed) != 3 {
		t.Fatalf("auth.LoginFailed count = %d (%+v), want 3", len(loginFailed), loginFailed)
	}
	if loginFailed[0].User != nil || loginFailed[0].Login != "nobody@example.test" {
		t.Errorf("unknown-user LoginFailed = %+v, want nil User and login nobody@example.test", loginFailed[0])
	}
	if loginFailed[1].User == nil || loginFailed[1].User.Email != "ada@example.test" {
		t.Errorf("known-user LoginFailed = %+v, want ada@example.test", loginFailed[1])
	}
	if len(loginThrottled) != 1 || loginThrottled[0].RetryAfter <= 0 {
		t.Errorf("auth.LoginThrottled = %+v, want 1 with positive RetryAfter", loginThrottled)
	}

	// 7. Password reset link sent + password reset dispatch auth.PasswordResetLinkSent and auth.PasswordReset.
	guest.PostJSON("/forgot-password", map[string]any{"email": "ada@example.test"}).AssertOK()
	if len(resetLinkSent) != 1 || resetLinkSent[0].User.Email != "ada@example.test" {
		t.Fatalf("auth.PasswordResetLinkSent = %+v, want 1 for ada@example.test", resetLinkSent)
	}

	storeResetLink(t, client, "ada@example.test", resetToken, 0)
	guest.PostJSON("/reset-password", resetting("ada@example.test", resetToken, "a brand new secure password")).AssertOK()
	if len(passwordReset) != 1 || passwordReset[0].User.Email != "ada@example.test" {
		t.Fatalf("auth.PasswordReset = %+v, want 1 for ada@example.test", passwordReset)
	}
}
