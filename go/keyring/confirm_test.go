package keyring_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

func TestTooManyWrongPasswordsOnTheConfirmPageLockItForAMinute(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/confirm").AssertOK()

	for range 5 {
		b.PostJSON("/confirm/password", map[string]any{"password": wrong}).AssertUnprocessable()
	}
	for range 2 {
		b.PostJSON("/confirm/password", map[string]any{"password": password}).
			AssertTooManyRequests().
			AssertExactJSON(map[string]any{
				"reason":  "throttled",
				"message": "Too many login attempts. Please try again in 60 seconds.",
				"errors":  map[string]any{"password": []any{"Too many login attempts. Please try again in 60 seconds."}},
			})
	}

	locks := 0
	for _, row := range events(t, client) {
		if row.Type == "locked_out" {
			locks++
		}
	}
	if locks != 1 {
		t.Errorf("the lockout was logged %d times, want once", locks)
	}

	client.Travel(61 * time.Second)
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
}

func TestWrongPasswordsOnTheConfirmPageCountTowardTheSameCapAsSigningIn(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 100
		cfg.Limits.Consecutive = 2
	}))
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/confirm").AssertOK()

	b.PostJSON("/confirm/password", map[string]any{"password": wrong}).AssertUnprocessable()
	b.PostJSON("/confirm/password", map[string]any{"password": wrong}).AssertUnprocessable()
	b.PostJSON("/confirm/password", map[string]any{"password": password}).
		AssertTooManyRequests().
		AssertJSONPath("errors.password.0", "Too many failed attempts. Reset your password to sign in again.").
		AssertJSONPath("reason", "account_locked")

	// The password is refused for the account, signing in too.
	other := browser(client, "Browser 2")
	signIn(other, "taylor@example.test", password).AssertUnprocessable()
	if signedIn(t, other) {
		t.Error("the password signed in after the confirm page used up its failures in a row")
	}

	locked := false
	for _, row := range events(t, client) {
		if row.Type == "account_locked" {
			locked = row.AuthenticatableID != nil && *row.AuthenticatableID == id && text(row.Factor) == "password"
		}
	}
	if !locked {
		t.Errorf("the log holds %q, want the account's lock in it", typesOf(events(t, client)))
	}
}

func TestClearingTheAccountStartsTheConfirmPagesMinuteOver(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/confirm").AssertOK()

	for range 5 {
		b.PostJSON("/confirm/password", map[string]any{"password": wrong}).AssertUnprocessable()
	}
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertTooManyRequests()

	// The password's minute is counted under the mark the account was last
	// cleared under, as at sign in, so a password reset starts it over.
	clearAccount(t, client, "taylor@example.test")
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
}

func TestLockAfterHoldsThePasswordOnTheConfirmPage(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerIP = 0
		cfg.Limits.PerAccount = 3
		cfg.Limits.Consecutive = 0
		cfg.Limits.LockAfter = 2
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/confirm").AssertOK()

	// Two lockouts in a day.
	for range 2 {
		for range 3 {
			b.PostJSON("/confirm/password", map[string]any{"password": wrong}).AssertUnprocessable()
		}
		b.PostJSON("/confirm/password", map[string]any{"password": wrong}).AssertTooManyRequests()
		client.Travel(5 * time.Minute)
		b.GetJSON("/confirm").AssertOK()
	}

	// Past the lock, the account is held until it's cleared.
	client.Travel(10 * time.Minute)
	b.GetJSON("/confirm").AssertOK()
	b.PostJSON("/confirm/password", map[string]any{"password": password}).
		AssertTooManyRequests().
		AssertJSONPath("errors.password.0", "Too many failed attempts. Reset your password to sign in again.").
		AssertJSONPath("reason", "account_locked")

	clearAccount(t, client, "taylor@example.test")
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
}

func TestAConfirmTheRecordMovedOnFromIsEndedForBoth(t *testing.T) {
	parallel(t)

	var moveFirst atomic.Bool
	// Another request holding the same session moves its record on first,
	// as a copy of the cookie confirming at the same moment would.
	alongside := laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.ListenAtDispatch(func(ctx context.Context, _ keyring.FactorVerified[user]) error {
			if !moveFirst.Load() {
				return nil
			}
			now := date.Now(ctx).Unix()
			if _, err := db.Exec(ctx, "update keyring_sessions set replaced_by = 'elsewhere', replaced_at = ?, revoked_at = ? where revoked_at is null", now, now); err != nil {
				return err
			}
			_, err := db.Exec(ctx, `insert into keyring_sessions (id, origin, user_id, user_type, guard, device_id, assurance, ip,
					user_agent, authenticated_at, last_activity_at, expires_at, remembered)
				select 'elsewhere', id, user_id, user_type, guard, device_id, assurance, ip, user_agent, authenticated_at,
					last_activity_at, expires_at, remembered from keyring_sessions where replaced_by = 'elsewhere'`)

			return err
		}))
	})
	client := steppingUpWith(t, quick(), []laraveltest.Option{alongside})
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "KeyringContract/1.0 (Device 1)")
	b.GetJSON("/confirm").AssertOK()

	moveFirst.Store(true)
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
	moveFirst.Store(false)

	// Neither carries on.
	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if reason := endReasonOf(t, client, "elsewhere"); reason != "contested" {
		t.Errorf("the record it moved to ended for %q, want contested", reason)
	}

	var contested []eventRow
	for _, row := range events(t, client) {
		if row.Type == "session_contested" {
			contested = append(contested, row)
		}
	}
	if len(contested) != 1 || contested[0].AuthenticatableID == nil || *contested[0].AuthenticatableID != id ||
		contested[0].Severity != "warning" || text(contested[0].Meta) != `{"device":null}` {
		t.Errorf("the contest was logged as %+v", contested)
	}
}

func TestAConfirmWhoseRecordCantMoveEndsIt(t *testing.T) {
	parallel(t)

	client := steppingUpWith(t, quick(), []laraveltest.Option{withDDL})
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/confirm").AssertOK()
	record := sessionRows(t, client)[0].ID

	refuseMoves(t, client)
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertStatus(500)

	// Ended rather than left for a copy to carry on.
	if reason := endReasonOf(t, client, record); reason != "revoked" {
		t.Errorf("the record ended for %q, want revoked", reason)
	}
	if rows := sessionRows(t, client); len(rows) != 1 {
		t.Errorf("there are %d records, want the one", len(rows))
	}
	assertSignedOut(t, b.GetJSON("/user/sessions"))
}

// refuseMoves has the database refuse every record a session moves to.
func refuseMoves(t testing.TB, client *laraveltest.Client) {
	t.Helper()

	statements := []string{`create function keyring_refuse_moves() returns trigger as $$
			begin
				if new.origin is not null then raise exception 'no moves'; end if;
				return new;
			end
		$$ language plpgsql`,
		`create trigger keyring_refuse_moves before insert on keyring_sessions
			for each row execute function keyring_refuse_moves()`,
	}
	if onSQLite() {
		statements = []string{`create trigger keyring_refuse_moves before insert on keyring_sessions
			when new.origin is not null begin select raise(abort, 'no moves'); end`}
	} else if isMySQL(client.Context()) {
		statements = []string{`create trigger keyring_refuse_moves before insert on keyring_sessions
			for each row begin if new.origin is not null then signal sqlstate '45000' set message_text = 'no moves'; end if; end`}
	}
	for _, statement := range statements {
		if _, err := db.Exec(client.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
}

func TestASessionEndsOnceTheLevelItSignedInAtLapses(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.EndOnLapse = true
	}))
	id := createUser(t, client, "taylor@example.test")
	b, _ := atAAL2(t, client, id)
	record := sessionRows(t, client)[0].ID

	// Used within the hour AAL2 may go unused, it carries on.
	client.Travel(50 * time.Minute)
	if !signedIn(t, b) {
		t.Fatal("the session ended within the hour")
	}

	// An hour and more unused lapses AAL2, and the session with it, though
	// the session itself could go two hours.
	client.Travel(61 * time.Minute)
	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if reason := endReasonOf(t, client, record); reason != "idle" {
		t.Errorf("the session ended for %q, want idle", reason)
	}
}

func TestASessionEndsOnceTheLevelItSignedInAtRunsOut(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.EndOnLapse = true
		cfg.Sessions.Levels.AAL2.Absolute = 2 * time.Hour
	}))
	id := createUser(t, client, "taylor@example.test")
	b, _ := atAAL2(t, client, id)
	record := sessionRows(t, client)[0].ID

	for range 2 {
		client.Travel(50 * time.Minute)
		if !signedIn(t, b) {
			t.Fatal("the session ended before its two hours")
		}
	}

	client.Travel(21 * time.Minute)
	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if reason := endReasonOf(t, client, record); reason != "expired" {
		t.Errorf("the session ended for %q, want expired", reason)
	}
}

func TestASessionSignedInWithAPasswordAloneGoesByItsOwnIdleLimit(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.EndOnLapse = true
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	client.Travel(90 * time.Minute)
	if !signedIn(t, b) {
		t.Error("a password-only session ended within its two hours")
	}
}

func TestWithoutEndOnLapseASessionCarriesOnAtALowerLevel(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b, _ := atAAL2(t, client, id)

	client.Travel(61 * time.Minute)
	if !signedIn(t, b) {
		t.Error("the session ended as AAL2 lapsed")
	}
	b.GetJSON("/aal1").AssertNoContent()
}

func TestLevelLimitsThatCantWorkStopTheApplicationStarting(t *testing.T) {
	parallel(t)

	for _, change := range []func(cfg *keyring.Config){
		func(cfg *keyring.Config) { cfg.Sessions.Levels.AAL2.Idle = -time.Hour },
		func(cfg *keyring.Config) { cfg.Sessions.Levels.AAL3.Absolute = 500 * time.Millisecond },
	} {
		_, err := laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[user](change)}})
		if err == nil || !strings.Contains(err.Error(), "keyring: Sessions.Levels.AAL") {
			t.Errorf("the application started with %v, want Keyring to refuse the level's limit", err)
		}
	}
}

func TestAStepUpWithANegativeWindowFailsClosed(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.ChangesMiddleware = []web.Middleware{keyring.RequireFreshVerification[user]{Within: -time.Minute}}
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.PostJSON("/change", map[string]any{}).AssertStatus(500)
}

func TestAnAuthenticatorKeyringCantCheckRefusesTheConfirmRatherThanSkipIt(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowserWithPasswordAlone(t, client)
	at := client.Now().UTC().Truncate(time.Second)
	err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": "01ksecuritykey000000000000", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"factor": "security-key", "name": "YubiKey", "secret": "encrypted", "confirmed_at": at, "created_at": at, "updated_at": at,
	})
	if err != nil {
		t.Fatal(err)
	}
	b.GetJSON("/confirm").AssertOK().AssertJSONPath("props.factor", "password")

	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertUnprocessable().
		AssertJSONPath("errors.password.0", "Your account needs a sign-in method that isn't set up. Please contact support.").
		AssertJSONPath("reason", "unavailable")
}

// addSecurityKey gives the user a confirmed security key, a factor Keyring
// for Go can't check yet, as the PHP side would add it.
func addSecurityKey(t testing.TB, client *laraveltest.Client, id int64) {
	t.Helper()

	at := client.Now().UTC().Truncate(time.Second)
	err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": "01ksecuritykey000000000001", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"factor": "security-key", "name": "YubiKey", "secret": "encrypted", "confirmed_at": at, "created_at": at, "updated_at": at,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAStepUpFailsClosedForAnAuthenticatorKeyringCantCheck(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowserWithPasswordAlone(t, client)
	// The password a moment ago passes everything, until the PHP side adds
	// a security key.
	b.PostJSON("/change", map[string]any{}).AssertNoContent()
	b.GetJSON("/danger").AssertNoContent()
	b.GetJSON("/aal1").AssertNoContent()

	addSecurityKey(t, client, id)

	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
	assertConfirmRequired(t, b.GetJSON("/danger"))
	assertConfirmRequired(t, b.GetJSON("/aal1"))

	// The confirm page asks for the password, and refuses it as signing in
	// refuses the account.
	b.GetJSON("/confirm").AssertOK().AssertJSONPath("props.factor", "password")
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertUnprocessable().
		AssertJSONPath("errors.password.0", "Your account needs a sign-in method that isn't set up. Please contact support.").
		AssertJSONPath("reason", "unavailable")
	b.GetJSON("/aal1").AssertStatus(423)
}
