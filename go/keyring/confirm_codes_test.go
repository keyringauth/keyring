package keyring_test

import (
	"context"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// The confirm page with an authenticator app and recovery codes, as the
// PHP package's challenge pages take them for a step-up: the same factors,
// limits and single use codes as at sign in, a recovery code only ever
// beside another factor, and a failure logged without second_factor_failed,
// since a confirm has no first step to have passed.

// atAAL2WithApp signs a browser in as taylor@example.test with the
// password and the app's code, at the challenge.
func atAAL2WithApp(t testing.TB, client *laraveltest.Client, agent string) *laraveltest.Client {
	t.Helper()

	b := browser(client, agent)
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()

	return b
}

// confirmWith answers the confirm page for factor.
func confirmWith(b *laraveltest.Client, factor, proof string) *webtest.Response {
	field := "code"
	if factor == "password" {
		field = "password"
	}

	return b.PostJSON("/confirm/"+factor, map[string]any{field: proof})
}

func TestTheAppAndThePasswordConfirmAUserWithTwoOnePageAtATime(t *testing.T) {
	parallel(t)

	var failures []keyring.FactorFailed[user]
	client := steppingUpWith(t, quick(), []laraveltest.Option{laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.ListenAtDispatch(func(_ context.Context, e keyring.FactorFailed[user]) error {
			failures = append(failures, e)

			return nil
		}))
	})})
	_, app := userWithApp(t, client, "taylor@example.test")
	b := atAAL2WithApp(t, client, "Browser 1")
	client.Travel(stale)

	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
	b.GetJSON("/confirm").AssertOK().
		AssertJSONPath("props.factor", "totp").
		AssertJSONPath("props.alternatives", []any{map[string]any{"factor": "password", "id": nil, "name": "Password"}})

	confirmWith(b, "totp", "000000").AssertUnprocessable().
		AssertJSONPath("errors.code.0", "That didn't work. Check it and try again.")
	confirmWith(b, "totp", code(client, 0)).AssertStatus(202).
		AssertExactJSON(map[string]any{"status": "challenge", "page": "confirm", "redirect": site("/confirm")})
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

	b.GetJSON("/confirm").AssertOK().
		AssertJSONPath("props.factor", "password").
		AssertJSONPath("props.alternatives", []any{})
	confirmWith(b, "password", password).AssertOK().AssertJSONPath("status", "authenticated")
	b.PostJSON("/change", map[string]any{}).AssertNoContent()

	confirmed := loggedOf(t, client, "confirmed")
	if len(confirmed) != 1 || *confirmed[0].Meta != `{"factors":["totp","password"]}` {
		t.Errorf("confirmed was logged as %+v", confirmed)
	}
	// Once at the confirm, and nothing says a first step had passed.
	failed := loggedOf(t, client, "factor_failed")
	if len(failed) != 1 || *failed[0].Factor != "totp" || failed[0].Severity != "warning" {
		t.Errorf("factor_failed was logged as %+v", failed)
	}
	if second := loggedOf(t, client, "second_factor_failed"); len(second) != 0 {
		t.Errorf("a wrong code at the confirm was logged as %+v", second)
	}
	if len(failures) != 1 || failures[0].Purpose != "confirm" || failures[0].AuthenticatorID != app || failures[0].AfterFirstFactor() {
		t.Errorf("FactorFailed was %+v", failures)
	}
	if meta := authenticatorOf(t, client, app).Meta; meta == nil || *meta == `{"algorithm":"sha1"}` {
		t.Errorf("the confirm's step wasn't spent on the app: meta is %v", meta)
	}
}

func TestACodeSpentSigningInCantConfirmAndOneSpentConfirmingCantSignIn(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	userWithApp(t, client, "taylor@example.test")
	// Short of AAL2, so the confirm asks for the app alone.
	confirming := signedInBrowserWithPasswordAlone(t, client)
	assertConfirmRequired(t, confirming.GetJSON("/aal2"))

	atAAL2WithApp(t, client, "Browser 2")

	// This step's code went on the sign in, and an earlier one never works
	// after it.
	confirmWith(confirming, "totp", code(client, 0)).AssertUnprocessable()
	confirmWith(confirming, "totp", code(client, -1)).AssertUnprocessable()
	confirmWith(confirming, "totp", code(client, 1)).AssertOK()
	confirming.GetJSON("/aal2").AssertNoContent()

	later := browser(client, "Browser 3")
	passwordStep(t, later, "taylor@example.test")
	answer(later, "totp", code(client, 1)).AssertUnprocessable()
}

func TestARecoveryCodeStandsInForTheAppBesideThePasswordOnTheConfirmPage(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes, set := addRecoveryCodes(t, client, id)
	b := atAAL2WithApp(t, client, "Browser 1")
	client.Travel(stale)

	// One spent signing in, which can't confirm.
	other := browser(client, "Browser 2")
	passwordStep(t, other, "taylor@example.test")
	answer(other, "recovery", codes[1]).AssertOK()

	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
	b.GetJSON("/confirm").AssertOK().
		AssertJSONPath("props.factor", "totp").
		AssertJSONPath("props.alternatives", []any{
			map[string]any{"factor": "password", "id": nil, "name": "Password"},
			map[string]any{"factor": "recovery", "id": set, "name": "Recovery codes", "remaining": float64(7), "replace": true},
		})

	confirmWith(b, "recovery", codes[1]).AssertUnprocessable().
		AssertJSONPath("errors.code.0", "That didn't work. Check it and try again.")
	confirmWith(b, "recovery", codes[0]).AssertStatus(202)
	b.GetJSON("/confirm").AssertOK().
		AssertJSONPath("props.factor", "password").
		AssertJSONPath("props.alternatives", []any{})
	confirmWith(b, "password", password).AssertOK()
	b.PostJSON("/change", map[string]any{}).AssertNoContent()

	if confirmed := loggedOf(t, client, "confirmed"); len(confirmed) != 1 || *confirmed[0].Meta != `{"factors":["recovery","password"]}` {
		t.Errorf("confirmed was logged as %+v", confirmed)
	}
	if used := loggedOf(t, client, "recovery_code_used"); len(used) != 2 || *used[1].Meta != `{"remaining":6}` {
		t.Errorf("recovery_code_used was logged as %+v", used)
	}

	// And the one spent confirming can't sign in.
	later := browser(client, "Browser 3")
	passwordStep(t, later, "taylor@example.test")
	answer(later, "recovery", codes[0]).AssertUnprocessable()
	answer(later, "totp", code(client, 0)).AssertOK()
}

func TestARecoveryCodeBesideThePasswordReachesAAL2(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id, app := userWithApp(t, client, "taylor@example.test")
	codes, set := addRecoveryCodes(t, client, id)
	b := signedInBrowserWithPasswordAlone(t, client)

	assertConfirmRequired(t, b.GetJSON("/aal2"))
	b.GetJSON("/confirm").AssertOK().
		AssertJSONPath("props.authenticator.id", app).
		AssertJSONPath("props.alternatives", []any{
			map[string]any{"factor": "recovery", "id": set, "name": "Recovery codes", "remaining": float64(8), "replace": false},
		})

	confirmWith(b, "recovery", codes[0]).AssertOK()
	b.GetJSON("/aal2").AssertNoContent()
}

func TestARecoveryCodeAloneNeverConfirms(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes, set := addRecoveryCodes(t, client, id)
	b := atAAL2WithApp(t, client, "Browser 1")
	before := authenticatorOf(t, client, set)

	// A visit of its own asks for one factor, which a code never is.
	b.GetJSON("/confirm").AssertOK().
		AssertJSONPath("props.factor", "totp").
		AssertJSONPath("props.alternatives", []any{map[string]any{"factor": "password", "id": nil, "name": "Password"}})
	b.GetJSON("/confirm/recovery").AssertOK().AssertJSONPath("props.factor", "totp")
	confirmWith(b, "recovery", codes[0]).AssertUnprocessable()

	if after := authenticatorOf(t, client, set); *after.Secret != *before.Secret || after.LastUsedAt != nil {
		t.Error("a code the confirm couldn't take was spent")
	}
	if used := loggedOf(t, client, "recovery_code_used"); len(used) != 0 {
		t.Errorf("recovery_code_used was logged as %+v", used)
	}

	// Nor for a user with nothing else to stand in for: the password alone.
	otherCodes, _ := addRecoveryCodes(t, client, createUser(t, client, "otwell@example.test"))
	other := browser(client, "Browser 2")
	signIn(other, "otwell@example.test", password).AssertOK()
	client.Travel(stale)
	assertConfirmRequired(t, other.PostJSON("/change", map[string]any{}))
	other.GetJSON("/confirm").AssertOK().
		AssertJSONPath("props.factor", "password").
		AssertJSONPath("props.alternatives", []any{})
	confirmWith(other, "recovery", otherCodes[0]).AssertUnprocessable()
	assertConfirmRequired(t, other.PostJSON("/change", map[string]any{}))
}

func TestWrongCodesOnTheConfirmPageShareTheAppsMinuteWithSigningIn(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick())
	userWithApp(t, client, "taylor@example.test")
	b := atAAL2WithApp(t, client, "Browser 1")
	client.Travel(stale)
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

	stranger := browser(client, "Browser 2")
	passwordStep(t, stranger, "taylor@example.test")
	for range 3 {
		answer(stranger, "totp", "000000").AssertUnprocessable()
	}
	for range 2 {
		confirmWith(b, "totp", "000000").AssertUnprocessable()
	}

	confirmWith(b, "totp", code(client, 0)).AssertStatus(429).
		AssertJSONPath("errors.code.0", "Too many login attempts. Please try again in 60 seconds.")
	if lockouts := loggedOf(t, client, "locked_out"); len(lockouts) != 1 || *lockouts[0].Factor != "totp" {
		t.Errorf("the lockout was logged as %+v", lockouts)
	}
	// The password has a minute of its own.
	b.GetJSON("/confirm/password").AssertOK()
	confirmWith(b, "password", password).AssertStatus(202)

	client.Travel(time.Minute)
	confirmWith(b, "totp", code(client, 0)).AssertOK()
}

func TestFailuresInARowAtTheConfirmCountOnTheAppAsSigningIns(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 100
		cfg.Limits.Consecutive = 3
	}))
	_, app := userWithApp(t, client, "taylor@example.test")
	b := atAAL2WithApp(t, client, "Browser 1")
	client.Travel(stale)
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

	for range 3 {
		confirmWith(b, "totp", "000000").AssertUnprocessable()
	}

	type countRow struct {
		Authenticator string `db:"authenticator"`
		Failures      int64  `db:"failures"`
	}
	counted, err := db.Select[countRow](client.Context(), "select authenticator, failures from keyring_failure_counts where factor = 'totp'")
	if err != nil {
		t.Fatal(err)
	}
	if len(counted) != 1 || counted[0].Authenticator != app || counted[0].Failures != 3 {
		t.Errorf("the failures were counted as %+v, want 3 on the app", counted)
	}

	confirmWith(b, "totp", code(client, 0)).AssertStatus(429).
		AssertJSONPath("errors.code.0", "Too many failed attempts. Sign in another way, then remove this sign-in method and add it again.").
		AssertJSONPath("reason", "factor_locked")

	// The same app, refused at sign in too, and the account isn't locked.
	later := browser(client, "Browser 2")
	passwordStep(t, later, "taylor@example.test")
	answer(later, "totp", code(client, 0)).AssertStatus(429)
	if locked := loggedOf(t, client, "account_locked"); len(locked) != 0 {
		t.Errorf("a second factor's failures were logged as %+v", locked)
	}
}

func TestWithoutACapASecondFactorsFailuresInARowArentCounted(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 100
		cfg.Limits.Consecutive = 0
		cfg.Limits.LockAfter = 1
	}))
	userWithApp(t, client, "taylor@example.test")
	b := atAAL2WithApp(t, client, "Browser 1")
	client.Travel(stale)
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

	confirmWith(b, "totp", "000000").AssertUnprocessable()
	stranger := browser(client, "Browser 2")
	passwordStep(t, stranger, "taylor@example.test")
	answer(stranger, "totp", "000000").AssertUnprocessable()

	// LockAfter holds only a factor that can start a sign in, so there's
	// nothing to count them toward.
	counted, err := db.Table("keyring_failure_counts").Where("factor", "=", "totp").Count(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if counted != 0 {
		t.Errorf("the app has %d rows of failures in a row, want none", counted)
	}

	// The password's are still counted, for LockAfter to hold.
	confirmWith(b, "password", wrong).AssertUnprocessable()
	if counted, err := db.Table("keyring_failure_counts").Where("factor", "=", "password").Count(client.Context()); err != nil || counted != 1 {
		t.Errorf("the password has %d rows of failures in a row (%v), want one", counted, err)
	}
}

func TestAConfirmKeepsTheRequirementItStartedWith(t *testing.T) {
	parallel(t)

	strict := false
	client := steppingUp(t, quick().Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement {
		if strict {
			return keyring.AAL3.Requirement()
		}

		return keyring.AAL2.Requirement().IfEnrolled()
	}))
	userWithApp(t, client, "taylor@example.test")
	b := atAAL2WithApp(t, client, "Browser 1")
	client.Travel(stale)
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

	// Unlike a sign in, a confirm isn't asked the policy again: it was
	// started with what the change needs.
	strict = true

	confirmWith(b, "totp", code(client, 0)).AssertStatus(202)
	confirmWith(b, "password", password).AssertOK().AssertJSONPath("status", "authenticated")
}
