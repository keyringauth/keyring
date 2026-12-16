package keyring_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/keyringtest"
)

func TestLevelHelpersAndVerificationProvedAt(t *testing.T) {
	parallel(t)

	if keyring.LevelNone.String() != "None" || keyring.AAL1.String() != "AAL1" || keyring.AAL2.String() != "AAL2" || keyring.AAL3.String() != "AAL3" {
		t.Fatalf("unexpected Level.String() values: %q %q %q %q", keyring.LevelNone, keyring.AAL1, keyring.AAL2, keyring.AAL3)
	}
	if !keyring.AAL2.AtLeast(keyring.AAL1) || !keyring.AAL2.AtLeast(keyring.AAL2) || keyring.AAL1.AtLeast(keyring.AAL2) {
		t.Fatal("unexpected Level.AtLeast behavior")
	}

	for name, want := range map[string]keyring.Level{
		"none": keyring.LevelNone,
		"NONE": keyring.LevelNone,
		"aal1": keyring.AAL1,
		"AAL2": keyring.AAL2,
		"AaL3": keyring.AAL3,
	} {
		got, err := keyring.LevelFromName(name)
		if err != nil || got != want {
			t.Fatalf("LevelFromName(%q) = %v, %v; want %v", name, got, err, want)
		}
	}
	if _, err := keyring.LevelFromName("aal4"); err == nil {
		t.Fatal("expected error for unknown level name")
	}

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	pwd := keyring.Verification{Factor: "password", Categories: []string{keyring.Knowledge}, At: now}
	totpV := keyring.Verification{Factor: "totp", Categories: []string{keyring.Possession}, At: now}
	if got := keyring.LevelOf(nil); got != keyring.LevelNone {
		t.Fatalf("LevelOf(nil) = %v, want None", got)
	}
	if got := keyring.LevelOf([]keyring.Verification{pwd}); got != keyring.AAL1 {
		t.Fatalf("LevelOf(pwd) = %v, want AAL1", got)
	}
	if got := keyring.LevelOf([]keyring.Verification{pwd, totpV}); got != keyring.AAL2 {
		t.Fatalf("LevelOf(pwd, totp) = %v, want AAL2", got)
	}

	// Verification.ProvedAt():
	if !pwd.ProvedAt().Equal(now) {
		t.Fatalf("expected ProvedAt() == At, got %v", pwd.ProvedAt())
	}
	earlier := now.Add(-10 * time.Minute)
	later := now.Add(10 * time.Minute)
	unknown := time.Time{}

	vEarlier := keyring.Verification{Factor: "sso", At: now, AuthenticatedAt: &earlier}
	if !vEarlier.ProvedAt().Equal(earlier) {
		t.Fatalf("expected earlier AuthenticatedAt, got %v", vEarlier.ProvedAt())
	}
	vLater := keyring.Verification{Factor: "sso", At: now, AuthenticatedAt: &later}
	if !vLater.ProvedAt().Equal(now) {
		t.Fatalf("expected At when AuthenticatedAt is later, got %v", vLater.ProvedAt())
	}
	vUnknown := keyring.Verification{Factor: "sso", At: now, AuthenticatedAt: &unknown}
	if !vUnknown.ProvedAt().IsZero() {
		t.Fatalf("expected zero time for unknown AuthenticatedAt, got %v", vUnknown.ProvedAt())
	}
	vZeroAt := keyring.Verification{Factor: "sso", AuthenticatedAt: &earlier}
	if !vZeroAt.ProvedAt().IsZero() {
		t.Fatalf("expected zero time when At is zero, got %v", vZeroAt.ProvedAt())
	}
}

func stepUpAPIApp(t testing.TB, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *keyring.Keyring[user]) {
	t.Helper()

	k := quick(configure...)
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Web = func(route *routing.Router, _ *config.Config) {
			parseAsk := func(r *web.Request) (*keyring.Level, *time.Time, error) {
				var level *keyring.Level
				var since *time.Time
				if name := r.URL.Query().Get("level"); name != "" {
					parsed, err := keyring.LevelFromName(name)
					if err != nil {
						return nil, nil, err
					}
					level = &parsed
				}
				if raw := r.URL.Query().Get("since"); raw != "" {
					sec, err := strconv.ParseInt(raw, 10, 64)
					if err != nil {
						return nil, nil, err
					}
					at := time.Unix(sec, 0).UTC()
					since = &at
				}

				return level, since, nil
			}

			route.Get("/authorize", func(r *web.Request) *web.Response {
				level, since, err := parseAsk(r)
				if err != nil {
					return web.Fail(err)
				}
				res, err := keyring.From[user](r).StepUp().UnlessMet(r, level, since)
				if err != nil {
					return web.Fail(err)
				}
				if res != nil {
					return res
				}

				return web.NoContent()
			})
			route.Get("/authorize/silently", func(r *web.Request) *web.Response {
				level, since, err := parseAsk(r)
				if err != nil {
					return web.Fail(err)
				}
				met, err := keyring.From[user](r).StepUp().Meets(r, level, since)
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(met)
			})
			route.Get("/assurance", func(r *web.Request) *web.Response {
				var since *time.Time
				if raw := r.URL.Query().Get("since"); raw != "" {
					sec, err := strconv.ParseInt(raw, 10, 64)
					if err != nil {
						return web.Fail(err)
					}
					at := time.Unix(sec, 0).UTC()
					since = &at
				}
				a := keyring.From[user](r).SessionAssurance(r)
				level, err := a.Level(since)
				if err != nil {
					return web.Fail(err)
				}
				aal1, err := a.CountingToward(keyring.AAL1, since)
				if err != nil {
					return web.Fail(err)
				}
				aal2, err := a.CountingToward(keyring.AAL2, since)
				if err != nil {
					return web.Fail(err)
				}
				all, err := a.All()
				if err != nil {
					return web.Fail(err)
				}
				factorNames := func(vs []keyring.Verification) []string {
					names := make([]string, 0, len(vs))
					for _, v := range vs {
						names = append(names, v.Factor)
					}
					slices.Sort(names)

					return names
				}

				return web.JSON(map[string]any{
					"level":         level.String(),
					"signedInLevel": a.SignedInLevel().String(),
					"aal1":          factorNames(aal1),
					"aal2":          factorNames(aal2),
					"all":           factorNames(all),
				})
			})
		}
	}))
	client.FreezeSecond()

	return client, k
}

func TestSessionAssuranceClocksAndSince(t *testing.T) {
	parallel(t)

	client, k := stepUpAPIApp(t, func(cfg *keyring.Config) {
		cfg.Sessions.Levels.AAL2.Absolute = 10 * time.Minute
	})
	kt := keyringtest.New[user](t, client)
	id := createUser(t, client, "taylor@example.com")
	u, _ := model.Find[user](client.Context(), id)

	// Guest has proved nothing.
	var body struct {
		Level         string   `json:"level"`
		SignedInLevel string   `json:"signedInLevel"`
		AAL1          []string `json:"aal1"`
		AAL2          []string `json:"aal2"`
		All           []string `json:"all"`
	}
	guest := browser(client, "Guest")
	if err := json.Unmarshal([]byte(guest.GetJSON("/assurance").AssertOK().Body), &body); err != nil {
		t.Fatal(err)
	}
	if body.Level != "None" || body.SignedInLevel != "None" || len(body.AAL1) != 0 || len(body.All) != 0 {
		t.Fatalf("unexpected guest assurance: %+v", body)
	}

	// Password alone holds AAL1.
	b1 := browser(client, "Browser 1")
	signIn(b1, "taylor@example.com", password).AssertOK()
	signedInAt := date.Now(client.Context()).Unix()
	if err := json.Unmarshal([]byte(b1.GetJSON("/assurance").AssertOK().Body), &body); err != nil {
		t.Fatal(err)
	}
	if body.Level != "AAL1" || body.SignedInLevel != "AAL1" || !slices.Equal(body.AAL1, []string{"password"}) || !slices.Equal(body.All, []string{"password"}) {
		t.Fatalf("unexpected password assurance: %+v", body)
	}

	// Since filter excludes proofs made before the cutoff.
	client.Travel(time.Minute)
	if err := json.Unmarshal([]byte(b1.GetJSON("/assurance?since="+strconv.FormatInt(signedInAt, 10)).AssertOK().Body), &body); err != nil {
		t.Fatal(err)
	}
	if body.Level != "AAL1" {
		t.Fatalf("expected AAL1 at exact signedInAt, got %s", body.Level)
	}
	if err := json.Unmarshal([]byte(b1.GetJSON("/assurance?since="+strconv.FormatInt(signedInAt+1, 10)).AssertOK().Body), &body); err != nil {
		t.Fatal(err)
	}
	if body.Level != "None" || len(body.AAL1) != 0 || !slices.Equal(body.All, []string{"password"}) {
		t.Fatalf("expected None after signedInAt+1, got %+v", body)
	}

	// Password + TOTP holds AAL2, then lapses back to AAL1 past AAL2.Absolute.
	totpAuth := kt.Add(&u, keyringtest.TOTP())
	b2 := browser(client, "Browser 2")
	signIn(b2, "taylor@example.com", password).AssertStatus(202)
	b2.PostJSON("/login/challenge/totp", map[string]any{"code": kt.TOTPCode(totpAuth, 0)}).AssertOK()

	if err := json.Unmarshal([]byte(b2.GetJSON("/assurance").AssertOK().Body), &body); err != nil {
		t.Fatal(err)
	}
	if body.Level != "AAL2" || body.SignedInLevel != "AAL2" || !slices.Equal(body.AAL2, []string{"password", "totp"}) {
		t.Fatalf("expected AAL2 with password+totp, got %+v", body)
	}

	// Past AAL2's 10-minute absolute limit, level drops to AAL1 and AAL2 counting list is empty,
	// while AAL1 and All still contain both proofs.
	client.Travel(11 * time.Minute)
	if err := json.Unmarshal([]byte(b2.GetJSON("/assurance").AssertOK().Body), &body); err != nil {
		t.Fatal(err)
	}
	if body.Level != "AAL1" || len(body.AAL2) != 0 || !slices.Equal(body.AAL1, []string{"password", "totp"}) || !slices.Equal(body.All, []string{"password", "totp"}) {
		t.Fatalf("expected AAL2 lapsed to AAL1, got %+v", body)
	}

	// Removing the TOTP authenticator removes it from SessionAssurance everywhere.
	if _, err := k.ForceRemoveAuthenticator(client.Context(), &u, totpAuth.ID); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(b2.GetJSON("/assurance").AssertOK().Body), &body); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(body.All, []string{"password"}) {
		t.Fatalf("expected removed TOTP to disappear from All(), got %+v", body.All)
	}
}

func TestStepUpAPIGuestAndValidation(t *testing.T) {
	parallel(t)

	client, _ := stepUpAPIApp(t)
	createUser(t, client, "taylor@example.com")

	// Guest gets 401 on JSON for both UnlessMet and Meets.
	guest := browser(client, "Guest")
	guest.GetJSON("/authorize?level=aal1").AssertStatus(http.StatusUnauthorized)
	guest.GetJSON("/authorize/silently?level=aal1").AssertStatus(http.StatusUnauthorized)

	// Invalid arguments return 500 (error).
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.com", password).AssertOK()
	now := date.Now(client.Context()).Unix()

	for _, path := range []string{"/authorize", "/authorize/silently"} {
		b.GetJSON(path).AssertStatus(http.StatusInternalServerError)
		b.GetJSON(path + "?level=none").AssertStatus(http.StatusInternalServerError)
		b.GetJSON(path + "?since=" + strconv.FormatInt(now+10, 10)).AssertStatus(http.StatusInternalServerError)
	}

	// Exact StepUpClockLeeway boundary: now+5s is clamped to now and allowed,
	// while now+6s is rejected as in the future.
	leeway := int64(keyring.StepUpClockLeeway / time.Second)
	b.GetJSON("/authorize?since=" + strconv.FormatInt(now+leeway, 10)).AssertStatus(http.StatusNoContent)
	if got := b.GetJSON("/authorize/silently?since=" + strconv.FormatInt(now+leeway, 10)).AssertOK().Body; got != "true" {
		t.Fatalf("expected Meets at exact StepUpClockLeeway (now+%ds) == true, got %q", leeway, got)
	}
	b.GetJSON("/authorize?since=" + strconv.FormatInt(now+leeway+1, 10)).AssertStatus(http.StatusInternalServerError)
	b.GetJSON("/authorize/silently?since=" + strconv.FormatInt(now+leeway+1, 10)).AssertStatus(http.StatusInternalServerError)
}

func TestStepUpAPILevelAndSince(t *testing.T) {
	parallel(t)

	// Policy asks AAL1 at sign-in so a user with TOTP can sign in at AAL1 and step up to AAL2.
	k := quick().Require(func(_ context.Context, _ *user, _ keyring.Attempt) keyring.Requirement {
		return keyring.AAL1.Requirement()
	})
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Web = func(route *routing.Router, _ *config.Config) {
			route.Get("/authorize", func(r *web.Request) *web.Response {
				var level *keyring.Level
				var since *time.Time
				if name := r.URL.Query().Get("level"); name != "" {
					l, err := keyring.LevelFromName(name)
					if err != nil {
						return web.Fail(err)
					}
					level = &l
				}
				if raw := r.URL.Query().Get("since"); raw != "" {
					sec, err := strconv.ParseInt(raw, 10, 64)
					if err != nil {
						return web.Fail(err)
					}
					at := time.Unix(sec, 0).UTC()
					since = &at
				}
				res, err := keyring.From[user](r).StepUp().UnlessMet(r, level, since)
				if err != nil {
					return web.Fail(err)
				}
				if res != nil {
					return res
				}

				return web.NoContent()
			})
			route.Get("/authorize/silently", func(r *web.Request) *web.Response {
				var level *keyring.Level
				var since *time.Time
				if name := r.URL.Query().Get("level"); name != "" {
					l, err := keyring.LevelFromName(name)
					if err != nil {
						return web.Fail(err)
					}
					level = &l
				}
				if raw := r.URL.Query().Get("since"); raw != "" {
					sec, err := strconv.ParseInt(raw, 10, 64)
					if err != nil {
						return web.Fail(err)
					}
					at := time.Unix(sec, 0).UTC()
					since = &at
				}
				met, err := keyring.From[user](r).StepUp().Meets(r, level, since)
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(met)
			})
		}
	}))
	client.FreezeSecond()
	kt := keyringtest.New[user](t, client)

	id := createUser(t, client, "taylor@example.com")
	u, _ := model.Find[user](client.Context(), id)
	totpAuth := kt.Add(&u, keyringtest.TOTP())

	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.com", password).AssertOK()

	// Level AAL2 not met yet: Meets=false, UnlessMet=423 confirm (building on password).
	if got := b.GetJSON("/authorize/silently?level=aal2").AssertOK().Body; got != "false" {
		t.Fatalf("expected Meets(aal2) == false, got %q", got)
	}
	b.GetJSON("/authorize?level=aal2").AssertStatus(http.StatusLocked).AssertJSONPath("page", "confirm")

	// Confirming TOTP alone completes AAL2 because it built on password.
	b.PostJSON("/confirm/totp", map[string]any{"code": kt.TOTPCode(totpAuth, 0)}).AssertOK()
	b.GetJSON("/authorize?level=aal2").AssertStatus(http.StatusNoContent)
	if got := b.GetJSON("/authorize/silently?level=aal2").AssertOK().Body; got != "true" {
		t.Fatalf("expected Meets(aal2) == true after confirm, got %q", got)
	}

	// AAL3 is unreachable: Meets=false, UnlessMet=403 enroll-first, no confirm started.
	if got := b.GetJSON("/authorize/silently?level=aal3").AssertOK().Body; got != "false" {
		t.Fatalf("expected Meets(aal3) == false, got %q", got)
	}
	b.GetJSON("/authorize?level=aal3").AssertStatus(http.StatusForbidden).AssertJSONPath("status", "enroll-first")

	// Freshness + level together: advance time, ask for both level=aal2 and since=later.
	confirmedAt := date.Now(client.Context()).Unix()
	client.Travel(2 * time.Minute)
	later := confirmedAt + 60

	if got := b.GetJSON("/authorize/silently?level=aal2&since=" + strconv.FormatInt(later, 10)).AssertOK().Body; got != "false" {
		t.Fatalf("expected Meets(aal2, later) == false, got %q", got)
	}
	b.GetJSON("/authorize?level=aal2&since="+strconv.FormatInt(later, 10)).AssertStatus(http.StatusLocked).AssertJSONPath("page", "confirm")

	// Both factors required in one confirm.
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertStatus(http.StatusAccepted)
	b.PostJSON("/confirm/totp", map[string]any{"code": kt.TOTPCode(totpAuth, 0)}).AssertOK()

	b.GetJSON("/authorize?level=aal2&since=" + strconv.FormatInt(later, 10)).AssertStatus(http.StatusNoContent)
	if got := b.GetJSON("/authorize/silently?level=aal2&since=" + strconv.FormatInt(later, 10)).AssertOK().Body; got != "true" {
		t.Fatalf("expected Meets(aal2, later) == true after confirming both, got %q", got)
	}

	// Level + since where level is impossible (AAL3) answers 403 enroll-first without starting a confirm.
	b.GetJSON("/authorize?level=aal3&since="+strconv.FormatInt(later, 10)).AssertStatus(http.StatusForbidden).AssertJSONPath("status", "enroll-first")
	b.PostJSON("/confirm/totp", map[string]any{"code": kt.TOTPCode(totpAuth, 1)}).AssertStatus(http.StatusUnprocessableEntity)
}

func TestStepUpAPIFailsClosedOnUnregisteredFactorAndImpersonation(t *testing.T) {
	parallel(t)

	k := quick(func(cfg *keyring.Config) {
		cfg.Features.Impersonation = true
		cfg.Impersonation.Middleware = []web.Middleware{}
	}).AllowImpersonationWhen(func(_ context.Context, impersonator, target *user) bool {
		return impersonator.Email == "admin@example.com" && target.Email == "taylor@example.com"
	})
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Web = func(route *routing.Router, _ *config.Config) {
			route.Get("/authorize", func(r *web.Request) *web.Response {
				res, err := keyring.From[user](r).StepUp().UnlessMet(r, new(keyring.AAL1), nil)
				if err != nil {
					return web.Fail(err)
				}
				if res != nil {
					return res
				}

				return web.NoContent()
			})
			route.Get("/authorize/silently", func(r *web.Request) *web.Response {
				met, err := keyring.From[user](r).StepUp().Meets(r, new(keyring.AAL1), nil)
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(met)
			})
		}
	}))
	client.FreezeSecond()

	createUser(t, client, "admin@example.com")
	taylorID := createUser(t, client, "taylor@example.com")

	// Impersonating browser gets 403 impersonating.
	admin := browser(client, "Admin Browser")
	signIn(admin, "admin@example.com", password).AssertOK()
	admin.PostJSON("/impersonate/"+itoa(taylorID), nil).AssertOK()
	admin.GetJSON("/authorize").AssertStatus(http.StatusForbidden).AssertJSONPath("status", "impersonating")

	// Unregistered factor on Taylor's account fails closed on Meets and UnlessMet.
	taylor := browser(client, "Taylor Browser")
	signIn(taylor, "taylor@example.com", password).AssertOK()
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	if err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": str.ULID(), "authenticatable_type": `App\Models\User`, "authenticatable_id": taylorID,
		"factor": "security-key", "name": "YubiKey", "confirmed_at": now, "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	if got := taylor.GetJSON("/authorize/silently").AssertOK().Body; got != "false" {
		t.Fatalf("expected Meets to fail closed when account has unregistered factor, got %q", got)
	}
	taylor.GetJSON("/authorize").AssertStatus(http.StatusLocked).AssertJSONPath("page", "confirm")
}

func TestSessionAssuranceSinceAndProvedSince(t *testing.T) {
	parallel(t)

	k := quick()
	client := newApp(t, k, laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Web = func(route *routing.Router, _ *config.Config) {
			route.Get("/check-since", func(r *web.Request) *web.Response {
				sec, _ := strconv.ParseInt(r.URL.Query().Get("t"), 10, 64)
				cutoff := time.Unix(sec, 0).UTC()
				a := keyring.From[user](r).SessionAssurance(r)
				since, err := a.Since(cutoff)
				if err != nil {
					return web.Fail(err)
				}
				provedSince, err := a.ProvedSince(cutoff)
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(map[string]any{
					"since":       len(since),
					"provedSince": len(provedSince),
				})
			})
		}
	}))
	client.FreezeSecond()

	id := createUser(t, client, "taylor@example.com")
	u, _ := model.Find[user](client.Context(), id)
	now := date.Now(client.Context()).Unix()
	hourAgo := now - 3600

	// Session with a verification checked now, but whose AuthenticatedAt was an hour ago.
	b := browser(client, "Browser 1").ActingAs(&u).WithSession(map[string]any{
		"keyring.verified": map[string]any{
			"sso": map[string]any{
				"factor":           "sso",
				"authenticator":    nil,
				"categories":       []string{keyring.Knowledge},
				"at":               now,
				"authenticated_at": hourAgo,
			},
		},
	})

	cutoff := now - 60
	var got struct {
		Since       int `json:"since"`
		ProvedSince int `json:"provedSince"`
	}
	res := b.GetJSON("/check-since?t=" + strconv.FormatInt(cutoff, 10)).AssertOK()
	if err := json.Unmarshal([]byte(res.Body), &got); err != nil {
		t.Fatal(err)
	}
	if got.Since != 1 || got.ProvedSince != 0 {
		t.Fatalf("expected Since=1, ProvedSince=0, got %+v", got)
	}
}

func TestStepUpAPIAAL1RefusesRecoveryCodeAlone(t *testing.T) {
	parallel(t)

	client, _ := stepUpAPIApp(t)
	kt := keyringtest.New[user](t, client)
	id := createUser(t, client, "taylor@example.com")
	u, _ := model.Find[user](client.Context(), id)
	kt.Add(&u, keyringtest.TOTP())
	codes := kt.Add(&u, keyringtest.RecoveryCodes())

	now := date.Now(client.Context()).Unix()
	recoveryOnly := map[string]any{
		"keyring.verified": map[string]any{
			codes.ID: map[string]any{
				"factor":        "recovery",
				"authenticator": codes.ID,
				"categories":    []string{keyring.Possession},
				"at":            now,
			},
		},
	}

	// A session holding only a recovery-code verification must not satisfy AAL1
	// (neither alone nor combined with since).
	b := browser(client, "Browser 1").ActingAs(&u).WithSession(recoveryOnly)
	if got := b.GetJSON("/authorize/silently?level=aal1").AssertOK().Body; got != "false" {
		t.Fatalf("expected Meets(AAL1) == false for recovery-only session, got %q", got)
	}
	if got := b.GetJSON("/authorize/silently?level=aal1&since=" + strconv.FormatInt(now, 10)).AssertOK().Body; got != "false" {
		t.Fatalf("expected Meets(AAL1, since) == false for recovery-only session, got %q", got)
	}
	b.GetJSON("/authorize?level=aal1").AssertStatus(http.StatusLocked).AssertJSONPath("page", "confirm")

	// Starting an AAL1 confirm on a session with no proofs yet must not offer
	// recovery codes on /confirm or accept a recovery code to satisfy AAL1.
	fresh := browser(client, "Browser 2").ActingAs(&u).WithSession(map[string]any{
		"keyring.verified": map[string]any{},
	})
	fresh.GetJSON("/authorize?level=aal1").AssertStatus(http.StatusLocked).AssertJSONPath("page", "confirm")

	var confirmPage struct {
		Factor       string `json:"factor"`
		Alternatives []struct {
			Factor string `json:"factor"`
		} `json:"alternatives"`
	}
	if err := json.Unmarshal([]byte(fresh.GetJSON("/confirm").AssertOK().Body), &confirmPage); err != nil {
		t.Fatal(err)
	}
	if confirmPage.Factor == "recovery" {
		t.Fatal("expected /confirm for AAL1 not to pick recovery as primary factor")
	}
	for _, alt := range confirmPage.Alternatives {
		if alt.Factor == "recovery" {
			t.Fatalf("expected /confirm for AAL1 not to offer recovery in alternatives: %+v", confirmPage.Alternatives)
		}
	}
	fresh.PostJSON("/confirm/recovery", map[string]any{"code": codes.Codes[0]}).AssertStatus(http.StatusUnprocessableEntity)
	if got := fresh.GetJSON("/authorize/silently?level=aal1").AssertOK().Body; got != "false" {
		t.Fatalf("expected Meets(AAL1) still false after rejected recovery code, got %q", got)
	}
}
