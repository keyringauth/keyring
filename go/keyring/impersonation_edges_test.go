package keyring_test

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// The impersonation's edges: what fails part way, what the application
// does itself while it lasts, and what a review of the port found.

// namelessUser is a user type with no Name field.
type namelessUser struct {
	ID            int64
	Email         string
	Password      *string
	RememberToken *string
	CreatedAt     *time.Time
	UpdatedAt     *time.Time
}

func (namelessUser) TableName() string { return "users" }

func (u namelessUser) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

func (u namelessUser) AuthPassword() string { return textOf(u.Password) }

func (u namelessUser) AuthRememberToken() string { return textOf(u.RememberToken) }

func TestAnImpersonatorWithNoNameIsNamedByWhatTheySignInWith(t *testing.T) {
	parallel(t)

	database := os.Getenv("KEYRING_TEST_DATABASE_URL")
	if database == "" {
		database = "sqlite::memory:"
	}
	k := keyring.New[namelessUser](func(cfg *keyring.Config) {
		cfg.Timebox = 0
		cfg.Features.Impersonation = true
		cfg.Impersonation.Middleware = []web.Middleware{}
	}).AllowImpersonationWhen(func(context.Context, *namelessUser, *namelessUser) bool { return true })
	client := laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver, postgres.Driver},
		Packages: []laravel.Package{k},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
		},
	}, laraveltest.Env(map[string]string{"DATABASE_URL": database, "BCRYPT_ROUNDS": "4"}), laraveltest.RefreshDatabase)
	createUser(t, client, "admin@example.test")
	taylor := createUser(t, client, "taylor@example.test")
	b := browser(client, "Admin's browser")
	signIn(b, "admin@example.test", password).AssertOK()

	b.PostJSON("/impersonate/"+itoa(taylor), map[string]any{}).AssertOK()

	sessions := listedSessions(t, b)
	if len(sessions) != 1 || sessions[0]["impersonated"] != true {
		t.Fatalf("the impersonating browser lists %v", sessions)
	}
	if name := sessions[0]["impersonator"].(map[string]any)["name"]; name != "admin@example.test" {
		t.Errorf("the impersonator is named %v, want what they sign in with", name)
	}
	b.DeleteJSON("/impersonate").AssertOK().AssertJSONPath("status", "impersonation-ended")
}

func TestARefusalsErrorAnswersAsKeyringsRouteDoesAndSaysNothingOfWhy(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := admitted(t, client, false)

	// The application's own route answers the error as it is.
	b.PostJSON("/own/impersonate-plainly/"+itoa(p.admin), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{
		"status": "impersonation-refused", "message": "You can't sign in as that user.",
	})
	res := b.WithHeader("Accept", "text/html").Post("/own/impersonate-plainly/"+itoa(p.admin), nil)
	res.AssertForbidden()
	if body := res.Body; strings.Contains(body, "self") || !strings.Contains(body, "sign in as that user.") {
		t.Errorf("the page says %q", body)
	}

	refused := &keyring.ImpersonationRefusedError{Reason: keyring.RefusalSelf}
	if refused.Error() != "You can't sign in as that user." {
		t.Errorf("the error says %q", refused.Error())
	}
}

func TestARefusalSaysWhyToTheApplicationsOwnCode(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := admitted(t, client, false)
	other := createUser(t, client, "admin@second.test")
	named(t, client, other, "Admin Bea")
	jess := createUser(t, client, "jess@example.test")

	b.GetJSON("/own/refusal/" + itoa(p.admin)).AssertExactJSON(map[string]any{"refusal": keyring.RefusalSelf, "allows": false})
	b.GetJSON("/own/refusal/" + itoa(other)).AssertExactJSON(map[string]any{"refusal": keyring.RefusalNotAllowed, "allows": false})
	b.GetJSON("/own/refusal/" + itoa(p.taylor)).AssertExactJSON(map[string]any{"refusal": nil, "allows": true})

	b.PostJSON("/own/impersonate/"+itoa(other), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{"refused": keyring.RefusalNotAllowed})

	// A second start while impersonating, logged on the admin.
	b.PostJSON("/own/impersonate/"+itoa(p.taylor), map[string]any{}).AssertOK()
	b.PostJSON("/own/impersonate/"+itoa(jess), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{"refused": keyring.RefusalImpersonating})

	refused := metaOfType(t, client, p.admin, "impersonation_refused")
	if len(refused) != 2 || refused[0]["reason"] != "not_allowed" || refused[1]["reason"] != "impersonating" {
		t.Errorf("the admin's log has %v", refused)
	}
}

func TestWithTheFeatureOffOrNoSayTheRefusalSaysSo(t *testing.T) {
	parallel(t)

	// One application at a time: on PostgreSQL, each holds its database
	// transaction until its test ends.
	t.Run("off", func(t *testing.T) {
		off := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) { cfg.Features.Impersonation = false }))
		b, p := admitted(t, off, false)
		b.GetJSON("/own/refusal/" + itoa(p.taylor)).AssertExactJSON(map[string]any{"refusal": keyring.RefusalDisabled, "allows": false})
	})
	t.Run("no say", func(t *testing.T) {
		unsaid := impersonatingApp(t, impersonation(nil))
		b, p := admitted(t, unsaid, false)
		b.GetJSON("/own/refusal/" + itoa(p.taylor)).AssertExactJSON(map[string]any{"refusal": keyring.RefusalNoCallback, "allows": false})
	})
}

func TestAStartThatCantHandTheBrowserOverPutsItBackAndLogsTheEnd(t *testing.T) {
	var announced []keyring.RegisteredSessionEnded
	var started []keyring.ImpersonationStarted[user]
	client := impersonatingApp(t, impersonation(&gate{}), announcements(&announced), listening(&started))
	b, p := admitted(t, client, false)
	keyring.OnHandingOverForTest(t.Cleanup, func(context.Context) error {
		return errors.New("the browser couldn't be handed over")
	})

	b.PostJSON("/own/impersonate-plainly/"+itoa(p.taylor), map[string]any{}).AssertStatus(500)

	// The admin is where they were, the note flashed before the start kept
	// for the next page alone.
	b.GetJSON("/note").AssertExactJSON(map[string]any{"note": "kept for the next page"})
	b.GetJSON("/note").AssertExactJSON(map[string]any{"note": ""})
	b.GetJSON("/banner").AssertJSONPath("active", false)
	if sessions := listedSessions(t, b); len(sessions) != 1 || sessions[0]["impersonated"] != false || sessions[0]["current"] != true {
		t.Errorf("the browser lists %v", sessions)
	}
	b.GetJSON("/aal2").AssertNoContent()

	// The user's record was taken back unannounced, and the start logged
	// as ended, failed, on both accounts.
	for _, row := range sessionRows(t, client) {
		if row.UserID != itoa(p.taylor) {
			continue
		}
		if row.RevokedAt == nil || text(row.EndReason) != "revoked" || row.AnnouncedAt == nil {
			t.Errorf("the impersonated record is %+v, want it revoked and noted as announced", row)
		}
	}
	if len(announced) != 0 || len(started) != 0 {
		t.Errorf("announced %+v and started %+v", announced, started)
	}
	for _, id := range []int64{p.admin, p.taylor} {
		if ended := metaOfType(t, client, id, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "failed" || ended[0]["returned"] != true {
			t.Errorf("user %d's log has %v", id, ended)
		}
	}

	// And a start after works.
	keyring.OnHandingOverForTest(t.Cleanup, func(context.Context) error { return nil })
	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertOK()
}

// Going back gives the browser the guard's remember cookie again before
// the session moves to its new record. When that move fails, the browser
// is signed out, and the cookie given a moment before is taken back with
// the rest, rather than set after the guard's own forgetting of it.
func TestGoingBackThatFailsOnceTheGuardsCookieIsKeptTakesItBack(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := started(t, client, true)
	refuseEnding(t, client, "new.user_id = '"+itoa(p.admin)+"' and new.replaced_by is not null")

	res := b.DeleteJSON("/impersonate").AssertStatus(500)

	for _, name := range []string{"remember_web", rememberedSession} {
		if set := res.Cookie(name); set == nil || set.MaxAge >= 0 {
			t.Errorf("the %s cookie wasn't taken back: %v", name, set)
		}
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
}

func TestGoingBackThatFailsSignsOutAndEndsTheAdminsSession(t *testing.T) {
	var ended []keyring.ImpersonationEnded[user]
	client := impersonatingApp(t, impersonation(&gate{}), listening(&ended))
	b, p := started(t, client, true)
	keyring.OnGoingBackForTest(t.Cleanup, func(context.Context) error {
		return errors.New("the browser couldn't go back")
	})

	res := b.DeleteJSON("/impersonate").AssertStatus(500)

	for _, name := range []string{"remember_web", rememberedSession} {
		if set := res.Cookie(name); set == nil || set.MaxAge >= 0 {
			t.Errorf("the %s cookie wasn't taken back: %v", name, set)
		}
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil {
			t.Errorf("record %+v is still open", row)
		}
	}
	// Announced as stopped, without going back.
	if len(ended) != 1 || ended[0].Reason != "stopped" || ended[0].Returned {
		t.Errorf("ImpersonationEnded was %+v", ended)
	}
	if logged := metaOfType(t, client, p.taylor, "impersonation_ended"); len(logged) != 1 || logged[0]["returned"] != false {
		t.Errorf("the user's log has %v", logged)
	}
}

func TestAnEndThatCantEndTheAdminsSessionLeavesItForTheNextRequest(t *testing.T) {
	var ended []keyring.ImpersonationEnded[user]
	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Sessions.EndOnLapse = true
	}), listening(&ended))
	b, p := started(t, client, false)
	refuseEnding(t, client, "new.user_id = '"+itoa(p.admin)+"' and new.revoked_at is not null")

	// Nothing to go back to, and the admin's session won't end.
	b.DeleteJSON("/impersonate").AssertStatus(500)
	if len(ended) != 0 {
		t.Fatalf("an end that failed was announced: %+v", ended)
	}

	drop := "drop trigger keyring_refuse_ending on keyring_sessions"
	if onSQLite() {
		drop = "drop trigger keyring_refuse_ending"
	}
	if _, err := db.Exec(client.Context(), drop); err != nil {
		t.Fatal(err)
	}

	// The next request claims the end again, and sees it through.
	assertSignedOut(t, b.GetJSON("/user/sessions"))
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil {
			t.Errorf("record %+v is still open", row)
		}
	}
	if len(ended) != 1 || ended[0].Returned {
		t.Errorf("ImpersonationEnded was %+v, want it once", ended)
	}
}

func TestAComebackIsAtTheLevelTheAdminsSessionStillHolds(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Sessions.Idle = 30 * time.Minute
		cfg.Impersonation.Lifetime = 3 * time.Hour
	}))
	b, p := started(t, client, true)

	// Away long enough for the impersonated session, and the admin's AAL1,
	// to idle out; their remembered session holds on.
	client.Travel(40 * time.Minute)
	assertBack(t, b.GetJSON("/user/sessions"))

	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil && (row.UserID != itoa(p.admin) || row.Assurance != 0) {
			t.Errorf("the open record is %+v, want the admin's at no level", row)
		}
	}
	b.GetJSON("/aal1").AssertStatus(423)
}

func TestTheParkedSessionCarriedOnByRememberMeElsewhereIsAReuse(t *testing.T) {
	var reused []keyring.RememberMeReused[user]
	client := impersonatingApp(t, impersonation(&gate{}), listening(&reused))
	admin := createUser(t, client, "admin@example.test")
	named(t, client, admin, "Admin Ada")
	taylor := createUser(t, client, "taylor@example.test")
	app := addTotp(t, client, admin, 30)
	b := browser(client, "Admin's browser")
	held := heldAfter(b.PostJSON("/admin-in?totp="+app+"&remember=1", map[string]any{}).AssertNoContent())
	b.PostJSON("/impersonate/"+itoa(taylor), map[string]any{}).AssertOK()

	// The admin's cookies, used in another browser while this one
	// impersonates, carry their parked session on there.
	stolen := lostSession(t, client, held, "Somewhere else")
	if !signedIn(t, stolen) {
		t.Fatal("the cookies didn't bring the parked session back")
	}

	// The impersonating browser finds the session it parked carried on
	// elsewhere, and ends it: a cookie used twice.
	assertSignedOut(t, b.GetJSON("/user/sessions"))

	if len(reused) != 1 || reused[0].User == nil || reused[0].User.ID != admin {
		t.Errorf("RememberMeReused was %+v, want it once, for the admin", reused)
	}
	if signedIn(t, stolen) {
		t.Error("the browser the cookies were used in is still signed in")
	}
	if open := carriedOn(t, client); len(open) != 0 {
		t.Errorf("records %v are still in use", open)
	}
}

func TestAResumeLandingWhileTheParkedSessionEndsIsFollowedAndAReuse(t *testing.T) {
	var reused []keyring.RememberMeReused[user]
	client := impersonatingApp(t, impersonation(&gate{}), listening(&reused))
	b, p := started(t, client, true)
	var parked string
	for _, row := range sessionRows(t, client) {
		if row.UserID == itoa(p.admin) {
			parked = row.ID
		}
	}

	// "Remember me" carries the parked session on, as the PHP side's
	// resume() does, between finding its record and ending it.
	var resumed atomic.Bool
	keyring.OnEndingParkedForTest(t.Cleanup, func(ctx context.Context) {
		if resumed.Swap(true) {
			return
		}
		now := time.Now().Unix()
		if _, err := db.Exec(ctx, "update keyring_sessions set replaced_by = 'resumed', replaced_at = ? where id = ?", now, parked); err != nil {
			t.Error(err)
		}
		if _, err := db.Exec(ctx, `insert into keyring_sessions (id, origin, user_id, user_type, guard, device_id, assurance,
				ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered)
			select 'resumed', coalesce(origin, id), user_id, user_type, guard, device_id, 0, ip, user_agent,
				authenticated_at, last_activity_at, expires_at, true from keyring_sessions where id = ?`, parked); err != nil {
			t.Error(err)
		}
	})

	b.PostJSON("/logout", map[string]any{}).AssertNoContent()

	if !resumed.Load() {
		t.Fatal("ending the parked session never paused")
	}
	if reason := endReasonOf(t, client, "resumed"); reason != "reused" {
		t.Errorf("the record it was carried on to ended for %q, want reused", reason)
	}
	if len(reused) != 1 {
		t.Errorf("RememberMeReused was %+v, want it once", reused)
	}
	if open := carriedOn(t, client); len(open) != 0 {
		t.Errorf("records %v are still in use", open)
	}
}

func TestKeyringsOwnRouteRefusesACopyFromBeforeAStartToo(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))
	admin := createUser(t, client, "admin@example.test")
	named(t, client, admin, "Admin Ada")
	taylor := createUser(t, client, "taylor@example.test")
	jess := createUser(t, client, "jess@example.test")
	app := addTotp(t, client, admin, 30)
	b := browser(client, "Admin's browser")
	signedInCookie := b.PostJSON("/admin-in?totp="+app, map[string]any{}).AssertNoContent().Cookie(sessionCookie(client))
	copied := copyOf(t, client, signedInCookie, "Admin's browser")

	b.PostJSON("/impersonate/"+itoa(taylor), map[string]any{}).AssertOK()
	copied.PostJSON("/impersonate/"+itoa(jess), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{
		"status": "impersonation-refused", "message": "You can't sign in as that user.",
	})

	if refused := metaOfType(t, client, admin, "impersonation_refused"); len(refused) != 1 || refused[0]["reason"] != "impersonating" {
		t.Errorf("the admin's log has %v", refused)
	}
	if len(metaOfType(t, client, jess, "impersonation_started")) != 0 {
		t.Error("an impersonation of jess started")
	}
	// The impersonation the copy couldn't reach ended as revoked, and was
	// announced.
	for _, row := range sessionRows(t, client) {
		if row.UserID == itoa(taylor) && (text(row.EndReason) != "revoked" || row.AnnouncedAt == nil) {
			t.Errorf("taylor's impersonated record is %+v, want it revoked and announced", row)
		}
	}
	// So the browser that started it finds it ended, and goes back.
	assertBack(t, b.GetJSON("/user/sessions"))
}

func TestAStartThatCantTakeTheAdminsLockFailsAndStartsNothing(t *testing.T) {
	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := admitted(t, client, false)
	keyring.WaitForOwnerForTest(t.Cleanup, 100*time.Millisecond)
	release, err := keyring.HoldOwnerForTest(client.Context(), &user{ID: p.admin})
	if err != nil {
		t.Fatal(err)
	}

	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertStatus(500)
	release()

	if len(metaOfType(t, client, p.admin, "impersonation_started")) != 0 {
		t.Error("the start was logged")
	}
	for _, row := range sessionRows(t, client) {
		if row.UserID == itoa(p.taylor) {
			t.Errorf("an impersonated record %+v was saved", row)
		}
	}
	if sessions := listedSessions(t, b); len(sessions) != 1 || sessions[0]["impersonated"] != false {
		t.Errorf("the browser lists %v", sessions)
	}
}

func TestTheImpersonationLastsNoLongerThanASession(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Sessions.Absolute = 30 * time.Minute
		cfg.Impersonation.Lifetime = time.Hour
	}))
	b, p := started(t, client, false)

	until := client.Now().Add(30 * time.Minute)
	for _, row := range sessionRows(t, client) {
		if row.UserID == itoa(p.taylor) && row.ExpiresAt != until.Unix() {
			t.Errorf("the impersonated record expires at %d, want %d", row.ExpiresAt, until.Unix())
		}
	}
	b.GetJSON("/banner").AssertJSONPath("banner.expiresAt", until.UTC().Format("2006-01-02T15:04:05-07:00"))
}

func TestAUserWhoMayNotSignInIsNeitherImpersonatedNorKeptSo(t *testing.T) {
	parallel(t)

	var kept atomic.Bool
	k := impersonation(&gate{}).AllowSignInWhen(func(_ context.Context, u *user) bool {
		return !kept.Load() || u.Email != "taylor@example.test"
	})
	client := impersonatingApp(t, k)
	b, p := admitted(t, client, false)

	// At a start: refused, without the gate being asked.
	kept.Store(true)
	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertForbidden()
	if refused := metaOfType(t, client, p.admin, "impersonation_refused"); len(refused) != 1 || refused[0]["reason"] != "not_allowed" {
		t.Errorf("the admin's log has %v", refused)
	}

	// While it runs: it ends, back to the admin.
	kept.Store(false)
	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertOK()
	kept.Store(true)
	assertBack(t, b.GetJSON("/user/sessions"))
	if ended := metaOfType(t, client, p.taylor, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "revoked" || ended[0]["returned"] != true {
		t.Errorf("the user's log has %v", ended)
	}
}

func TestAnImpersonatedSessionNeitherCountsNorEndsUnderTheSessionLimit(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Sessions.Max = 1
	}))
	b, p := started(t, client, false)

	// The user signs in twice of their own: the limit ends their first,
	// and leaves the impersonated session be.
	first := browser(client, "Taylor's browser")
	signIn(first, "taylor@example.test", password).AssertOK()
	second := browser(client, "Taylor's other browser")
	signIn(second, "taylor@example.test", password).AssertOK()

	if signedIn(t, first) {
		t.Error("the user's first session outlasted the limit")
	}
	if !signedIn(t, second) {
		t.Error("the user's second session was ended")
	}
	b.GetJSON("/banner").AssertJSONPath("active", true)
	for _, row := range sessionRows(t, client) {
		if row.UserID == itoa(p.taylor) && row.UserAgent == nil && row.RevokedAt != nil {
			t.Errorf("the impersonated record %+v ended", row)
		}
	}
}

func TestTheRequestRiskSignalsDontRunWhileImpersonating(t *testing.T) {
	parallel(t)

	k := impersonation(&gate{}).RiskSignals(found{signal: "request", score: 90, asked: true, at: []keyring.Checkpoint{keyring.CheckpointRequest}})
	client := impersonatingApp(t, k)
	b, _ := started(t, client, false)

	b.WithHeader(asking, "request").GetJSON("/user/sessions").AssertOK()
	b.GetJSON("/banner").AssertJSONPath("active", true)
	if entries := riskEntries(t, client); len(entries) != 0 {
		t.Errorf("risk was assessed: %+v", entries)
	}
}

func TestSigningInAsSomeoneWhileImpersonatingEndsTheImpersonationFirst(t *testing.T) {
	var ended []keyring.ImpersonationEnded[user]
	var order []string
	client := impersonatingApp(t, impersonation(&gate{}), listening(&ended),
		laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.Listeners = append(options.Listeners,
				laravel.Listen(func(context.Context, keyring.ImpersonationEnded[user]) error {
					order = append(order, "ended")

					return nil
				}),
				laravel.Listen(func(context.Context, keyring.Authenticated[user]) error {
					order = append(order, "signed in")

					return nil
				}))
		}))
	b, p := started(t, client, true)
	jess := createUser(t, client, "jess@example.test")
	order = nil

	b.PostJSON("/own/sign-in-as/"+itoa(jess), map[string]any{}).AssertOK().AssertExactJSON(map[string]any{"signed_in": float64(jess)})

	// Signed out of the impersonation, the admin's parked session with it,
	// once, before the sign in: nothing is left to go back to.
	if len(ended) != 1 || ended[0].Reason != "signed_out" || ended[0].Returned {
		t.Errorf("ImpersonationEnded was %+v", ended)
	}
	if strings.Join(order, ", ") != "ended, signed in" {
		t.Errorf("the events came as %v, want the end first", order)
	}
	for _, row := range sessionRows(t, client) {
		if row.UserID != itoa(jess) && row.RevokedAt == nil {
			t.Errorf("record %+v is still open", row)
		}
	}

	// The browser is jess's now, not impersonating, and the next request
	// keeps it so rather than ending it as lost.
	b.GetJSON("/banner").AssertExactJSON(map[string]any{"active": false, "impersonator": nil, "banner": nil})
	sessions := listedSessions(t, b)
	if len(sessions) != 1 || sessions[0]["impersonated"] != false || sessions[0]["current"] != true {
		t.Errorf("the browser lists %v", sessions)
	}
	if logged := metaOfType(t, client, p.admin, "impersonation_ended"); len(logged) != 1 || logged[0]["reason"] != "signed_out" {
		t.Errorf("the admin's log has %v", logged)
	}
}

func TestAnAttemptWhileImpersonatingSignsNobodyIn(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := started(t, client, false)
	createUser(t, client, "jess@example.test")

	b.WithoutRedirects().PostJSON("/own/attempt", map[string]any{"email": "jess@example.test", "password": password}).AssertStatus(302)

	b.GetJSON("/banner").AssertJSONPath("active", true)
	if len(metaOfType(t, client, p.taylor, "impersonation_ended")) != 0 {
		t.Error("the impersonation ended")
	}
}

func TestTheApplicationsOwnSignOutAndInWhileImpersonatingEndsIt(t *testing.T) {
	for _, path := range []string{"/own/log-in-as/%d?logout=1", "/own/log-in-as/%d"} {
		t.Run(path, func(t *testing.T) {
			var ended []keyring.ImpersonationEnded[user]
			client := impersonatingApp(t, impersonation(&gate{}), listening(&ended))
			b, p := started(t, client, false)
			jess := createUser(t, client, "jess@example.test")

			b.PostJSON(strings.Replace(path, "%d", itoa(jess), 1), map[string]any{}).AssertNoContent()

			if len(ended) != 1 || ended[0].Reason != "signed_out" {
				t.Errorf("ImpersonationEnded was %+v", ended)
			}
			// Both the admin's parked session and the impersonated session ended,
			// while Jess's new session was recorded immediately on auth.LoggedIn.
			openForJess := 0
			for _, row := range sessionRows(t, client) {
				if row.RevokedAt == nil {
					if row.UserID != itoa(jess) {
						t.Errorf("record %+v is still open", row)
					} else {
						openForJess++
					}
				}
			}
			if openForJess != 1 {
				t.Errorf("Jess has %d open records, want 1", openForJess)
			}
			// Jess, signed in by the application, is recorded as such.
			b.GetJSON("/banner").AssertJSONPath("active", false)
			if sessions := listedSessions(t, b); len(sessions) != 1 || sessions[0]["impersonated"] != false {
				t.Errorf("the browser lists %v", sessions)
			}
			if logged := metaOfType(t, client, p.taylor, "impersonation_ended"); len(logged) != 1 {
				t.Errorf("the user's log has %v", logged)
			}
		})
	}
}

func TestASessionTheApplicationEmptiesWhileImpersonatingEndsWhatItParked(t *testing.T) {
	var ended []keyring.ImpersonationEnded[user]
	client := impersonatingApp(t, impersonation(&gate{}), listening(&ended))
	b, _ := started(t, client, false)

	b.PostJSON("/own/flush", map[string]any{}).AssertNoContent()

	if len(ended) != 1 || ended[0].Reason != "signed_out" {
		t.Errorf("ImpersonationEnded was %+v", ended)
	}
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil {
			t.Errorf("record %+v is still open", row)
		}
	}
}

func TestSettingsAssignedWholeStillShowTheSessionToTheUser(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Impersonation = keyring.Impersonation{Lifetime: 2 * time.Hour}
	}))
	started(t, client, false)
	own := browser(client, "Taylor's browser")
	signIn(own, "taylor@example.test", password).AssertOK()

	if sessions := listedSessions(t, own); len(sessions) != 2 {
		t.Errorf("the user lists %v, want the impersonated session too", sessions)
	}
}

func TestAStartWhoseSessionCantBeSavedEndsItsRecord(t *testing.T) {
	parallel(t)

	var failing atomic.Bool
	client := impersonatingApp(t, impersonation(&gate{}), failingSessions(&failing)...)
	b, p := admitted(t, client, false)

	failing.Store(true)
	b.PostJSON("/impersonate/"+itoa(p.taylor), map[string]any{}).AssertStatus(500)
	failing.Store(false)

	for _, row := range sessionRows(t, client) {
		if row.UserID == itoa(p.taylor) && (row.RevokedAt == nil || text(row.EndReason) != "revoked") {
			t.Errorf("the impersonated record %+v is still open", row)
		}
	}
	// Nothing of the impersonation reached the browser.
	b.GetJSON("/banner").AssertJSONPath("active", false)
}
