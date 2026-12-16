package keyring_test

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/keyringtest"
	"keyringauth.com/go/webauthn"
)

const (
	testYubiKeyAAGUID  = "2fc0579f-8113-47ea-b116-bb5a8db9202a"
	testOtherKeyAAGUID = "73bb0cd4-e502-49b8-9c6f-b59445bf720b"
	keyNotAcceptedMsg  = "This key couldn't be added. Only certain security keys are accepted here, and this doesn't appear to be one of them."
)

func beginWebAuthnEnrollment(t testing.TB, b *laraveltest.Client, factor string, extra map[string]any) map[string]any {
	t.Helper()
	payload := map[string]any{}
	for k, v := range extra {
		payload[k] = v
	}

	return b.PostJSON("/user/authenticators/"+factor, payload).AssertOK().JSON[struct {
		Enrollment struct {
			Options map[string]any `json:"options"`
		} `json:"enrollment"`
	}]().Enrollment.Options
}

func TestSecurityKeyEnrollmentChallengeSignInAndRemoval(t *testing.T) {
	parallel(t)

	maker := keyringtest.NewVirtualManufacturer()
	client := managing(t, func(cfg *keyring.Config) {
		cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
		cfg.WebAuthn.AttestationRoots = []string{maker.Root}
	})
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowserWithPasswordAlone(t, client)

	// Begin enrolling a security key: cross-platform, discouraged residentKey, direct attestation.
	options := beginWebAuthnEnrollment(t, b, "security-key", map[string]any{"password": password})
	if options["attestation"] != "direct" {
		t.Fatalf("want attestation=direct, got %v", options["attestation"])
	}
	sel, _ := options["authenticatorSelection"].(map[string]any)
	if sel["authenticatorAttachment"] != "cross-platform" || sel["residentKey"] != "discouraged" || sel["userVerification"] != "preferred" {
		t.Fatalf("unexpected authenticatorSelection: %+v", sel)
	}

	// Confirm enrollment with an attested packed security key.
	key := maker.Key(testYubiKeyAAGUID)
	key.Origin = "http://localhost"
	confirmRes := b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
		"credential": key.Register(t, options),
		"name":       "YubiKey 5",
	}).AssertOK()
	authID := confirmRes.JSON[struct {
		Authenticator struct {
			ID     string `json:"id"`
			Factor string `json:"factor"`
			Name   string `json:"name"`
		} `json:"authenticator"`
	}]().Authenticator
	if authID.Factor != "security-key" || authID.Name != "YubiKey 5" {
		t.Fatalf("unexpected authenticator response: %+v", authID)
	}

	// DB row records attestation = "basic" and the AAGUID.
	type keyRow struct {
		AAGUID      *string `db:"aaguid"`
		Attestation *string `db:"attestation"`
		PublicKey   *string `db:"public_key"`
	}
	rows, err := db.Table("keyring_authenticators").Select("aaguid", "attestation", "public_key").Where("id", "=", authID.ID).Get[keyRow](client.Context())
	if err != nil || len(rows) != 1 {
		t.Fatalf("load row: %v len=%d", err, len(rows))
	}
	if rows[0].AAGUID == nil || *rows[0].AAGUID != testYubiKeyAAGUID {
		t.Fatalf("want aaguid %s, got %v", testYubiKeyAAGUID, rows[0].AAGUID)
	}
	if rows[0].Attestation == nil || *rows[0].Attestation != "basic" {
		t.Fatalf("want attestation basic, got %v", rows[0].Attestation)
	}
	if rows[0].PublicKey == nil || !strings.Contains(*rows[0].PublicKey, `"attestationType":"basic"`) || !strings.Contains(*rows[0].PublicKey, `"x5c"`) {
		t.Fatalf("public_key missing basic attestationType or x5c: %v", rows[0].PublicKey)
	}

	// Security keys never start a sign-in directly.
	guest := client.NewBrowser()
	guest.PostJSON("/login/security-key", map[string]any{"credential": map[string]any{}}).AssertStatus(404)

	// Sign in with password, then answer security-key challenge.
	guest.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertStatus(202)
	challenge := guest.GetJSON("/login/challenge").AssertOK().JSON[struct {
		Props struct {
			Factor    string `json:"factor"`
			Challenge struct {
				Options map[string]any `json:"options"`
			} `json:"challenge"`
		} `json:"props"`
	}]().Props
	if challenge.Factor != "security-key" {
		t.Fatalf("want security-key challenge, got %q", challenge.Factor)
	}
	guest.PostJSON("/login/challenge/security-key", map[string]any{
		"credential": key.Assert(t, challenge.Challenge.Options),
	}).AssertOK()

	// Remove security key (with password since it is the last second factor).
	b.DeleteJSON("/user/authenticators/"+authID.ID, map[string]any{"password": password}).AssertOK()
	count, err := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Where("factor", "=", "security-key").Count(client.Context())
	if err != nil || count != 0 {
		t.Fatalf("security key still present: count=%d err=%v", count, err)
	}
}

func TestSecurityKeysWorkWithPasskeysDisabled(t *testing.T) {
	parallel(t)

	maker := keyringtest.NewVirtualManufacturer()
	client := managing(t, func(cfg *keyring.Config) {
		cfg.Factors.Passkeys = false
		cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
		cfg.WebAuthn.AttestationRoots = []string{maker.Root}
	})
	createUser(t, client, "taylor@example.test")
	b := signedInBrowserWithPasswordAlone(t, client)

	// Passkey login options are 404 when passkeys are off.
	client.NewBrowser().GetJSON("/login/passkey/options").AssertStatus(404)

	// Security key enrollment and challenge still work.
	options := beginWebAuthnEnrollment(t, b, "security-key", map[string]any{"password": password})
	key := maker.Key(testYubiKeyAAGUID)
	key.Origin = "http://localhost"
	b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
		"credential": key.Register(t, options),
	}).AssertOK()

	guest := client.NewBrowser()
	guest.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertStatus(202)
	challengeOpts := guest.GetJSON("/login/challenge").AssertOK().JSON[struct {
		Props struct {
			Factor    string `json:"factor"`
			Challenge struct {
				Options map[string]any `json:"options"`
			} `json:"challenge"`
		} `json:"props"`
	}]().Props
	if challengeOpts.Factor != "security-key" {
		t.Fatalf("want security-key, got %q", challengeOpts.Factor)
	}
	guest.PostJSON("/login/challenge/security-key", map[string]any{
		"credential": key.Assert(t, challengeOpts.Challenge.Options),
	}).AssertOK()
}

func TestCustomWebAuthnKeyFactorAndPriorityOrdering(t *testing.T) {
	parallel(t)

	maker := keyringtest.NewVirtualManufacturer()
	client := managing(t, func(cfg *keyring.Config) {
		cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys()
		cfg.WebAuthn.Keys = []keyring.KeyFactor{
			{
				Key:     "staff-key",
				Profile: *keyring.SecurityKeys().WithAttestation().AllowOnly(testYubiKeyAAGUID),
			},
		}
		cfg.WebAuthn.AttestationRoots = []string{maker.Root}
	})
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowserWithPasswordAlone(t, client)

	// SignInMethods lists passkey, security-key, and staff-key as enrollable.
	methods, err := keyring.From[user](client.Context()).SignInMethods(client.Context(), &user{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"passkey", "security-key", "staff-key"} {
		if !slices.Contains(methods.Enrollable, want) {
			t.Fatalf("SignInMethods.Enrollable %v missing %q", methods.Enrollable, want)
		}
	}

	// Custom key factor cannot start a sign-in.
	client.NewBrowser().PostJSON("/login/staff-key", map[string]any{"credential": map[string]any{}}).AssertStatus(404)

	// Begin enrolling staff-key (account has only password so far -> needs password).
	options := beginWebAuthnEnrollment(t, b, "staff-key", map[string]any{"password": password})
	// Wrong model AAGUID is refused with key_not_accepted.
	wrongKey := maker.Key(testOtherKeyAAGUID)
	wrongKey.Origin = "http://localhost"
	res := b.PostJSON("/user/authenticators/staff-key/confirm", map[string]any{
		"credential": wrongKey.Register(t, options),
	}).AssertUnprocessable()
	res.AssertJSONPath("errors.credential.0", keyNotAcceptedMsg)

	// Allowed model AAGUID succeeds.
	options = beginWebAuthnEnrollment(t, b, "staff-key", map[string]any{"password": password})
	staffKey := maker.Key(testYubiKeyAAGUID)
	staffKey.Origin = "http://localhost"
	b.PostJSON("/user/authenticators/staff-key/confirm", map[string]any{
		"credential": staffKey.Register(t, options),
	}).AssertOK()

	// Add an established TOTP too (not default) and verify staff-key (priority 90) is offered ahead of totp (60).
	kt := keyringtest.New[user](t, client)
	kt.Add(&user{ID: id}, keyringtest.TOTP().Established())
	if _, err := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Update(client.Context(), db.Values{"is_default": false}); err != nil {
		t.Fatal(err)
	}

	// Priority: staff-key (90) is offered ahead of totp (60).
	guest := client.NewBrowser()
	guest.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertStatus(202)
	challenge := guest.GetJSON("/login/challenge").AssertOK().JSON[struct {
		Props struct {
			Factor    string `json:"factor"`
			Challenge struct {
				Options map[string]any `json:"options"`
			} `json:"challenge"`
		} `json:"props"`
	}]().Props
	if challenge.Factor != "staff-key" {
		t.Fatalf("want staff-key (priority 90) ahead of totp (60), got %q", challenge.Factor)
	}
	guest.PostJSON("/login/challenge/staff-key", map[string]any{
		"credential": staffKey.Assert(t, challenge.Challenge.Options),
	}).AssertOK()
}

func TestEstablishedSecurityKeySkipsFreeze(t *testing.T) {
	parallel(t)

	maker := keyringtest.NewVirtualManufacturer()
	client := managing(t, func(cfg *keyring.Config) {
		cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
		cfg.WebAuthn.AttestationRoots = []string{maker.Root}
	})
	id := createUser(t, client, "taylor@example.test")
	kt := keyringtest.New[user](t, client)

	// Add an established security key and an established TOTP, then add a recent TOTP to freeze changes.
	key := maker.Key(testYubiKeyAAGUID)
	key.Origin = "http://localhost"
	secKey := key.AddToAs(kt, &user{ID: id}, "security-key")
	monthAgo := client.Now().UTC().AddDate(0, -1, 0).Truncate(time.Second)
	if _, err := db.Table("keyring_authenticators").Where("id", "=", secKey.ID).Update(client.Context(), db.Values{"created_at": monthAgo, "confirmed_at": monthAgo}); err != nil {
		t.Fatal(err)
	}
	oldTotp := kt.Add(&user{ID: id}, keyringtest.TOTP().Established())

	// Sign in now so the session authenticated_at is after the established key's created_at.
	b := client.NewBrowser()
	b.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertStatus(202)
	challengeOpts := b.GetJSON("/login/challenge/security-key").AssertOK().JSON[struct {
		Props struct {
			Challenge struct {
				Options map[string]any `json:"options"`
			} `json:"challenge"`
		} `json:"props"`
	}]().Props.Challenge.Options
	b.PostJSON("/login/challenge/security-key", map[string]any{
		"credential": key.Assert(t, challengeOpts),
	}).AssertOK()

	// Add a new TOTP now, which triggers the freeze.
	kt.Add(&user{ID: id}, keyringtest.TOTP())

	// Removing the established TOTP without proof is refused as frozen, offering security-key to skip.
	b.DeleteJSON("/user/authenticators/"+oldTotp.ID, map[string]any{}).AssertUnprocessable().
		AssertJSONPath("frozen.skip.0", "security-key")

	// Request freeze-skip proof options for security-key, sign, and remove.
	proofOpts := b.PostJSON("/user/authenticators/security-key/proof-options", map[string]any{
		"action": "remove",
		"target": oldTotp.ID,
	}).AssertOK().JSON[struct {
		Options map[string]any `json:"options"`
	}]().Options

	b.DeleteJSON("/user/authenticators/"+oldTotp.ID, map[string]any{
		"proof": map[string]any{
			"factor":     "security-key",
			"credential": key.Assert(t, proofOpts),
		},
	}).AssertOK()
}

func TestAttestationRootsFileAndTrustsCallback(t *testing.T) {
	parallel(t)

	makerA := keyringtest.NewVirtualManufacturer()
	makerB := keyringtest.NewVirtualManufacturer()

	t.Run("PEM bundle file path", func(t *testing.T) {
		parallel(t)
		rootFile := filepath.Join(t.TempDir(), "roots.pem")
		if err := os.WriteFile(rootFile, []byte(makerA.Root+"\n"+makerB.Root), 0o600); err != nil {
			t.Fatal(err)
		}

		client := managing(t, func(cfg *keyring.Config) {
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
			cfg.WebAuthn.AttestationRoots = []string{rootFile}
		})
		createUser(t, client, "taylor@example.test")
		b := signedInBrowserWithPasswordAlone(t, client)

		options := beginWebAuthnEnrollment(t, b, "security-key", map[string]any{"password": password})
		keyB := makerB.Key(testYubiKeyAAGUID)
		keyB.Origin = "http://localhost"
		b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
			"credential": keyB.Register(t, options),
		}).AssertOK()
	})

	t.Run("TrustsAuthenticators per-AAGUID with base64 DER and cross-maker isolation", func(t *testing.T) {
		parallel(t)
		blockA, _ := pem.Decode([]byte(makerA.Root))
		derB64A := base64.StdEncoding.EncodeToString(blockA.Bytes)

		client := managing(t, func(cfg *keyring.Config) {
			cfg.Limits.Forms = 0
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
			cfg.WebAuthn.Trusts = keyring.TrustsAuthenticatorsFunc(func(_ context.Context, aaguid string) ([]string, error) {
				switch aaguid {
				case testYubiKeyAAGUID:
					return []string{derB64A}, nil
				case testOtherKeyAAGUID:
					return []string{"not-valid-cert-data"}, nil
				default:
					return nil, nil
				}
			})
		})
		createUser(t, client, "taylor@example.test")
		b := signedInBrowserWithPasswordAlone(t, client)

		// Maker B trying to certify Maker A's AAGUID is refused.
		opts := beginWebAuthnEnrollment(t, b, "security-key", map[string]any{"password": password})
		forged := makerB.Key(testYubiKeyAAGUID)
		forged.Origin = "http://localhost"
		forgedRes := b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
			"credential": forged.Register(t, opts),
		}).AssertUnprocessable()
		forgedRes.AssertJSONPath("errors.credential.0", keyNotAcceptedMsg)
		if len(forgedRes.Reported) != 0 {
			t.Fatalf("ordinary attestation rejection should not be reported: %v", forgedRes.Reported)
		}

		// Bad root returned by Trusts is reported via laravel.Report and refused with key_not_accepted.
		opts = beginWebAuthnEnrollment(t, b, "security-key", map[string]any{"password": password})
		badRootKey := makerA.Key(testOtherKeyAAGUID)
		badRootKey.Origin = "http://localhost"
		badRes := b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
			"credential": badRootKey.Register(t, opts),
		}).AssertUnprocessable()
		badRes.AssertJSONPath("errors.credential.0", keyNotAcceptedMsg)
		if !slices.ContainsFunc(badRes.Reported, func(err error) bool { return errors.Is(err, webauthn.ErrAttestationRoot) }) {
			t.Fatalf("expected ErrAttestationRoot to be reported, got %v", badRes.Reported)
		}

		// Maker A certifying its own AAGUID via base64 DER root succeeds.
		opts = beginWebAuthnEnrollment(t, b, "security-key", map[string]any{"password": password})
		good := makerA.Key(testYubiKeyAAGUID)
		good.Origin = "http://localhost"
		b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
			"credential": good.Register(t, opts),
		}).AssertOK()

		// Duplicate credential ID returns standard invalidMessage rather than key_not_accepted.
		opts = beginWebAuthnEnrollment(t, b, "security-key", map[string]any{"password": password})
		b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
			"credential": good.Register(t, opts),
		}).AssertUnprocessable().AssertJSONPath("errors.credential.0", "That didn't work. Check it and try again.")
	})
}

func TestWebAuthnAttestationConfigValidation(t *testing.T) {
	parallel(t)

	maker := keyringtest.NewVirtualManufacturer()
	cases := map[string]func(cfg *keyring.Config){
		"AAGUIDs without RequireAttestation on security-key": func(cfg *keyring.Config) {
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().AllowOnly(testYubiKeyAAGUID)
		},
		"AAGUIDs without RequireAttestation on passkey": func(cfg *keyring.Config) {
			cfg.WebAuthn.AAGUIDs = []string{testYubiKeyAAGUID}
		},
		"invalid AAGUID UUID": func(cfg *keyring.Config) {
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation().AllowOnly("not-a-uuid")
			cfg.WebAuthn.AttestationRoots = []string{maker.Root}
		},
		"missing attestation root file": func(cfg *keyring.Config) {
			cfg.WebAuthn.AttestationRoots = []string{"/nonexistent/path/roots.pem"}
		},
		"corrupt inline PEM root": func(cfg *keyring.Config) {
			cfg.WebAuthn.AttestationRoots = []string{"-----BEGIN CERTIFICATE-----\nnot-der\n-----END CERTIFICATE-----"}
		},
		"invalid custom key factor name": func(cfg *keyring.Config) {
			cfg.WebAuthn.Keys = []keyring.KeyFactor{{Key: "Bad_Key", Profile: *keyring.SecurityKeys()}}
		},
		"colliding custom key factor name": func(cfg *keyring.Config) {
			cfg.WebAuthn.Keys = []keyring.KeyFactor{{Key: "security-key", Profile: *keyring.SecurityKeys()}}
		},
		"duplicate custom key factor": func(cfg *keyring.Config) {
			cfg.WebAuthn.Keys = []keyring.KeyFactor{
				{Key: "dup-key", Profile: *keyring.SecurityKeys()},
				{Key: "dup-key", Profile: *keyring.SecurityKeys()},
			}
		},
		"ML-DSA only with RequireAttestation on security-key": func(cfg *keyring.Config) {
			cfg.WebAuthn.Algorithms = []string{"ML-DSA-65"}
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
			cfg.WebAuthn.AttestationRoots = []string{maker.Root}
		},
		"ML-DSA only with RequireAttestation on passkey": func(cfg *keyring.Config) {
			cfg.WebAuthn.Algorithms = []string{"ML-DSA-44", "ML-DSA-65"}
			cfg.WebAuthn.RequireAttestation = true
			cfg.WebAuthn.AttestationRoots = []string{maker.Root}
		},
		"ML-DSA only with RequireAttestation on custom key factor": func(cfg *keyring.Config) {
			cfg.WebAuthn.Algorithms = []string{"ML-DSA-87"}
			cfg.WebAuthn.Keys = []keyring.KeyFactor{
				{Key: "pq-key", Profile: *keyring.SecurityKeys().WithAttestation()},
			}
			cfg.WebAuthn.AttestationRoots = []string{maker.Root}
		},
		"empty Algorithms with only security keys enabled": func(cfg *keyring.Config) {
			cfg.Factors.Passkeys = false
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys()
			cfg.WebAuthn.Algorithms = nil
		},
	}

	for name, configure := range cases {
		t.Run(name, func(t *testing.T) {
			parallel(t)
			app, err := laravel.New(laravel.Options{
				Packages: []laravel.Package{quick(configure)},
			})
			if err == nil {
				_ = app.Close()
				t.Fatalf("%s: expected startup validation error, got nil", name)
			}
		})
	}
}

func TestAAL3EndToEndStepUpPolicyAndDegradation(t *testing.T) {
	parallel(t)

	maker := keyringtest.NewVirtualManufacturer()

	aal3Routes := func(route *routing.Router) {
		route.Get("/vault", func(*web.Request) *web.Response { return web.NoContent() }).
			Middleware(keyring.RequireAssurance[user]{Level: keyring.AAL3})
		route.Get("/bound", func(*web.Request) *web.Response { return web.NoContent() }).
			Middleware(keyring.RequireAssurance[user]{Level: keyring.AAL2, DeviceBound: true})
	}

	t.Run("attested security key reaches AAL3 with or without UV beside password", func(t *testing.T) {
		parallel(t)
		client := steppingUp(t, quick(func(cfg *keyring.Config) {
			cfg.Features.ManageAuthenticators = true
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
			cfg.WebAuthn.AttestationRoots = []string{maker.Root}
		}), aal3Routes)
		createUser(t, client, "taylor@example.test")

		// Enroll a U2F key (UV=false) through the real route.
		b := signedInBrowserWithPasswordAlone(t, client)
		opts := beginWebAuthnEnrollment(t, b, "security-key", map[string]any{"password": password})
		u2fKey := maker.U2FKey()
		u2fKey.Origin = "http://localhost"
		b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
			"credential": u2fKey.Register(t, opts),
		}).AssertOK()

		// Fresh sign-in with password + attested U2F key reaches AAL3.
		guest := client.NewBrowser()
		guest.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertStatus(202)
		challengeOpts := guest.GetJSON("/login/challenge").AssertOK().JSON[struct {
			Props struct {
				Challenge struct {
					Options map[string]any `json:"options"`
				} `json:"challenge"`
			} `json:"props"`
		}]().Props.Challenge.Options
		guest.PostJSON("/login/challenge/security-key", map[string]any{
			"credential": u2fKey.Assert(t, challengeOpts),
		}).AssertOK()

		guest.GetJSON("/vault").AssertNoContent()
		guest.GetJSON("/bound").AssertNoContent()

		// Clearing the attestation column drops the key from AAL3 on next sign-in.
		if _, err := db.Table("keyring_authenticators").Where("factor", "=", "security-key").Update(client.Context(), db.Values{"attestation": nil}); err != nil {
			t.Fatal(err)
		}
		guest2 := client.NewBrowser()
		guest2.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertStatus(202)
		challengeOpts = guest2.GetJSON("/login/challenge").AssertOK().JSON[struct {
			Props struct {
				Challenge struct {
					Options map[string]any `json:"options"`
				} `json:"challenge"`
			} `json:"props"`
		}]().Props.Challenge.Options
		guest2.PostJSON("/login/challenge/security-key", map[string]any{
			"credential": u2fKey.Assert(t, challengeOpts),
		}).AssertOK()

		guest2.GetJSON("/bound").AssertNoContent()
		guest2.GetJSON("/vault").AssertStatus(403).AssertJSONPath("status", "enroll-first")
	})

	t.Run("turning off RequireAttestation stops existing key from reaching AAL3", func(t *testing.T) {
		parallel(t)
		client := steppingUp(t, quick(func(cfg *keyring.Config) {
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys() // RequireAttestation = false
		}), aal3Routes)
		id := createUser(t, client, "taylor@example.test")
		kt := keyringtest.New[user](t, client)
		attested := kt.Add(&user{ID: id}, keyringtest.SecurityKey(true).Attested(testYubiKeyAAGUID).Established())

		// Even though the row has attestation="basic", the factor doesn't require attestation so AAL3 is not met.
		kt.ActingAs(&user{ID: id}, keyringtest.VerifiedWith(attested)).GetJSON("/bound").AssertNoContent()
		kt.ActingAs(&user{ID: id}, keyringtest.VerifiedWith(attested)).GetJSON("/vault").AssertStatus(403)
	})

	t.Run("narrowing AllowOnly keeps existing attested key valid for AAL3", func(t *testing.T) {
		parallel(t)
		client := steppingUp(t, quick(func(cfg *keyring.Config) {
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation().AllowOnly(testOtherKeyAAGUID)
			cfg.WebAuthn.AttestationRoots = []string{maker.Root}
		}), aal3Routes)
		id := createUser(t, client, "taylor@example.test")
		kt := keyringtest.New[user](t, client)
		existing := kt.Add(&user{ID: id}, keyringtest.SecurityKey(true).Attested(testYubiKeyAAGUID).Established())

		kt.ActingAs(&user{ID: id}, keyringtest.VerifiedWith(existing)).GetJSON("/vault").AssertNoContent()
	})

	t.Run("synced passkey UV beside non-UV attested key does not reach AAL3", func(t *testing.T) {
		parallel(t)
		client := steppingUp(t, quick(func(cfg *keyring.Config) {
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
			cfg.WebAuthn.AttestationRoots = []string{maker.Root}
		}), aal3Routes)
		id := createUser(t, client, "taylor@example.test")
		kt := keyringtest.New[user](t, client)

		syncedPasskey := keyringtest.NewVirtualAuthenticator()
		syncedPasskey.Synced = true
		syncedPasskey.Origin = "http://localhost"
		syncedPasskey.AddTo(kt, &user{ID: id})

		u2fKey := maker.U2FKey()
		u2fKey.Origin = "http://localhost"
		u2fKey.AddToAs(kt, &user{ID: id}, "security-key")

		// Sign in with synced passkey (possession+inherence, NOT device-bound/attested),
		// then step up to /vault: confirming the non-UV attested key still requires another non-possession factor (password) to reach AAL3!
		b := client.NewBrowser()
		loginOpts := b.GetJSON("/login/passkey/options").AssertOK().JSON[map[string]map[string]any]()["options"]
		b.PostJSON("/login/passkey", map[string]any{"credential": syncedPasskey.Assert(t, loginOpts)}).AssertOK()

		// Vault requires AAL3 -> 423 confirm.
		b.GetJSON("/vault").AssertStatus(423)
		// Confirm the non-UV attested security key first.
		confirmOpts := b.GetJSON("/confirm/security-key").AssertOK().JSON[struct {
			Props struct {
				Challenge struct {
					Options map[string]any `json:"options"`
				} `json:"challenge"`
			} `json:"props"`
		}]().Props.Challenge.Options
		// Answering security-key alone is NOT complete (202): synced passkey's inherence was discarded by AAL3's counted()!
		b.PostJSON("/confirm/security-key", map[string]any{
			"credential": u2fKey.Assert(t, confirmOpts),
		}).AssertStatus(202)
		// Providing password finishes AAL3!
		b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
		b.GetJSON("/vault").AssertNoContent()
	})

	t.Run("enroll-first detour continues after enrolling attested security key", func(t *testing.T) {
		parallel(t)
		client := steppingUp(t, quick(func(cfg *keyring.Config) {
			cfg.Features.ManageAuthenticators = true
			cfg.EnrollmentURL = "/settings/security"
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
			cfg.WebAuthn.AttestationRoots = []string{maker.Root}
		}), aal3Routes)
		createUser(t, client, "taylor@example.test")
		b := signedInBrowserWithPasswordAlone(t, client)

		// Hitting /vault as a browser navigation without an attested key redirects to EnrollmentURL and stores detour.
		navigating(b).Get("/vault").AssertRedirect("http://example.com/settings/security")

		// Enrolling an attested security key elevates session to AAL3 and returns continue="/vault".
		opts := beginWebAuthnEnrollment(t, b, "security-key", map[string]any{"password": password})
		key := maker.Key(testYubiKeyAAGUID)
		key.Origin = "http://localhost"
		b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
			"credential": key.Register(t, opts),
		}).AssertOK().AssertJSONPath("continue", "http://example.com/vault")

		// Session now passes /vault directly.
		b.GetJSON("/vault").AssertNoContent()
	})

	t.Run("AAL3 policy requires attested security key at sign-in", func(t *testing.T) {
		parallel(t)
		k := quick(func(cfg *keyring.Config) {
			cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
			cfg.WebAuthn.AttestationRoots = []string{maker.Root}
		}).Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement {
			return keyring.AAL3.Requirement()
		})
		client := newApp(t, k)
		id := createUser(t, client, "taylor@example.test")
		kt := keyringtest.New[user](t, client)

		// User has TOTP and an attested security key.
		kt.Add(&user{ID: id}, keyringtest.TOTP().Established())
		key := maker.Key(testYubiKeyAAGUID)
		key.Origin = "http://localhost"
		key.AddToAs(kt, &user{ID: id}, "security-key")

		b := client.NewBrowser()
		b.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertStatus(202)
		// Only security-key is offered (TOTP cannot meet AAL3).
		challenge := b.GetJSON("/login/challenge").AssertOK().JSON[struct {
			Props struct {
				Factor       string           `json:"factor"`
				Alternatives []map[string]any `json:"alternatives"`
				Challenge    struct {
					Options map[string]any `json:"options"`
				} `json:"challenge"`
			} `json:"props"`
		}]().Props
		if challenge.Factor != "security-key" || len(challenge.Alternatives) != 0 {
			t.Fatalf("want only security-key offered for AAL3 policy, got factor=%q alternatives=%v", challenge.Factor, challenge.Alternatives)
		}
		b.PostJSON("/login/challenge/security-key", map[string]any{
			"credential": key.Assert(t, challenge.Challenge.Options),
		}).AssertOK()
	})
}

func TestInstallCommandSupportsSecurityKeys(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.Command("keyring:install --factor=security-keys --require-second-factor").AssertSuccessful().
		AssertOutputContains("cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys()").
		AssertOutputContains("cfg.Features.ManageAuthenticators = true").
		AssertOutputContains("cfg.EnrollmentURL =")
}

func TestCrossFactorCredentialIsolation(t *testing.T) {
	parallel(t)

	maker := keyringtest.NewVirtualManufacturer()
	client := managing(t, func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 50
		cfg.Limits.PerIP = 50
		cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
		cfg.WebAuthn.Keys = []keyring.KeyFactor{
			{Key: "staff-key", Profile: *keyring.SecurityKeys().WithAttestation()},
		}
		cfg.WebAuthn.AttestationRoots = []string{maker.Root}
	})
	id := createUser(t, client, "taylor@example.test")
	kt := keyringtest.New[user](t, client)

	passkey := keyringtest.NewVirtualAuthenticator()
	passkey.Origin = "http://localhost"
	passkey.AddTo(kt, &user{ID: id})

	secKey := maker.Key(testYubiKeyAAGUID)
	secKey.Origin = "http://localhost"
	secKey.AddToAs(kt, &user{ID: id}, "security-key")

	staffKey := maker.Key(testOtherKeyAAGUID)
	staffKey.Origin = "http://localhost"
	staffKey.AddToAs(kt, &user{ID: id}, "staff-key")

	// security-key and staff-key cannot sign in at POST /login/passkey.
	for name, wrong := range map[string]*keyringtest.VirtualAuthenticator{
		"security-key": secKey,
		"staff-key":    staffKey,
	} {
		b := client.NewBrowser()
		opts := b.GetJSON("/login/passkey/options").AssertOK().JSON[map[string]map[string]any]()["options"]
		b.PostJSON("/login/passkey", map[string]any{"credential": wrong.Assert(t, opts)}).AssertUnprocessable()
		_ = name
	}

	// On challenge endpoints, a credential from one factor cannot answer another factor's challenge.
	challengeOpts := func(t *testing.T, b *laraveltest.Client, factor string) map[string]any {
		t.Helper()

		return b.GetJSON("/login/challenge/" + factor).AssertOK().JSON[struct {
			Props struct {
				Challenge struct {
					Options map[string]any `json:"options"`
				} `json:"challenge"`
			} `json:"props"`
		}]().Props.Challenge.Options
	}

	crossCases := []struct {
		target string
		wrong  *keyringtest.VirtualAuthenticator
		right  *keyringtest.VirtualAuthenticator
	}{
		{target: "passkey", wrong: secKey, right: passkey},
		{target: "passkey", wrong: staffKey, right: passkey},
		{target: "security-key", wrong: passkey, right: secKey},
		{target: "security-key", wrong: staffKey, right: secKey},
		{target: "staff-key", wrong: passkey, right: staffKey},
		{target: "staff-key", wrong: secKey, right: staffKey},
	}

	for _, tc := range crossCases {
		b := client.NewBrowser()
		b.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertStatus(202)
		opts := challengeOpts(t, b, tc.target)
		b.PostJSON("/login/challenge/"+tc.target, map[string]any{
			"credential": tc.wrong.Assert(t, opts),
		}).AssertUnprocessable()

		// Right key for the same factor succeeds on fresh challenge options.
		opts = challengeOpts(t, b, tc.target)
		b.PostJSON("/login/challenge/"+tc.target, map[string]any{
			"credential": tc.right.Assert(t, opts),
		}).AssertOK()
	}
}

func TestUnregisteredSecurityKeyFailsClosed(t *testing.T) {
	parallel(t)

	// App does NOT enable WebAuthn.SecurityKeys (nil).
	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	kt := keyringtest.New[user](t, client)

	// User has a confirmed security-key row (e.g. left over after config change or from PHP).
	kt.Add(&user{ID: id}, keyringtest.SecurityKey(false).Established())

	// Signing in with password must fail closed with 422 unavailable, never letting the user in.
	b := client.NewBrowser()
	b.PostJSON("/login", map[string]any{
		"email":    "taylor@example.test",
		"password": password,
	}).AssertUnprocessable().AssertJSONPath("reason", "unavailable")
}

func TestMLDSARefusedWithRequireAttestation(t *testing.T) {
	parallel(t)

	if !webauthn.MLDSAAvailable() {
		t.Skip("ML-DSA unavailable in this FIPS build")
	}

	maker := keyringtest.NewVirtualManufacturer()
	client := managing(t, func(cfg *keyring.Config) {
		cfg.Limits.Forms = 0
		cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
		cfg.WebAuthn.AttestationRoots = []string{maker.Root}
		cfg.WebAuthn.Algorithms = []string{"ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	})
	createUser(t, client, "taylor@example.test")
	b := signedInBrowserWithPasswordAlone(t, client)

	offeredAlgs := func(options map[string]any) []int64 {
		raw, _ := options["pubKeyCredParams"].([]any)
		out := make([]int64, 0, len(raw))
		for _, entry := range raw {
			m, _ := entry.(map[string]any)
			if alg, ok := m["alg"].(float64); ok {
				out = append(out, int64(alg))
			}
		}

		return out
	}

	// Passkey (RequireAttestation=false) still offers ES256 and all ML-DSA algorithms.
	passkeyOpts := beginWebAuthnEnrollment(t, b, "passkey", map[string]any{"password": password})
	wantPasskey := []int64{webauthn.ES256, webauthn.MLDSA44, webauthn.MLDSA65, webauthn.MLDSA87}
	if got := offeredAlgs(passkeyOpts); !slices.Equal(got, wantPasskey) {
		t.Fatalf("passkey pubKeyCredParams: want %v, got %v", wantPasskey, got)
	}

	// Security key (RequireAttestation=true) filters ML-DSA out, offering ES256 only.
	secKeyOpts := beginWebAuthnEnrollment(t, b, "security-key", map[string]any{"password": password})
	wantSecKey := []int64{webauthn.ES256}
	if got := offeredAlgs(secKeyOpts); !slices.Equal(got, wantSecKey) {
		t.Fatalf("security-key pubKeyCredParams: want %v, got %v", wantSecKey, got)
	}

	// An attested ML-DSA-65 key that ignores pubKeyCredParams is still refused with keyNotAcceptedMsg.
	pqKey := keyringtest.NewMLDSAVirtualAuthenticator(65).AttestedBy(maker, keyringtest.AttestationPacked)
	pqKey.Origin = "http://localhost"
	b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
		"credential": pqKey.Register(t, secKeyOpts),
	}).AssertUnprocessable().AssertJSONPath("errors.credential.0", keyNotAcceptedMsg)

	// An attested ES256 key on the same factor succeeds.
	secKeyOpts = beginWebAuthnEnrollment(t, b, "security-key", map[string]any{"password": password})
	es256Key := maker.Key(testYubiKeyAAGUID)
	es256Key.Origin = "http://localhost"
	b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
		"credential": es256Key.Register(t, secKeyOpts),
	}).AssertOK()
}

func TestPasskeyWithRequireAttestationAndAAGUIDsReachesAAL3(t *testing.T) {
	parallel(t)

	maker := keyringtest.NewVirtualManufacturer()
	aal3Routes := func(route *routing.Router) {
		route.Get("/vault", func(*web.Request) *web.Response { return web.NoContent() }).
			Middleware(keyring.RequireAssurance[user]{Level: keyring.AAL3})
	}

	client := steppingUp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.Forms = 0
		cfg.Features.ManageAuthenticators = true
		cfg.WebAuthn.RequireAttestation = true
		cfg.WebAuthn.AAGUIDs = []string{testYubiKeyAAGUID}
		cfg.WebAuthn.AttestationRoots = []string{maker.Root}
	}), aal3Routes)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowserWithPasswordAlone(t, client)

	// Unattested passkey is refused.
	opts := beginWebAuthnEnrollment(t, b, "passkey", map[string]any{"password": password})
	if opts["attestation"] != "direct" {
		t.Fatalf("want attestation=direct for attested passkey, got %v", opts["attestation"])
	}
	unattested := keyringtest.NewVirtualAuthenticator()
	unattested.Origin = "http://localhost"
	b.PostJSON("/user/authenticators/passkey/confirm", map[string]any{
		"credential": unattested.Register(t, opts),
	}).AssertUnprocessable().AssertJSONPath("errors.credential.0", keyNotAcceptedMsg)

	// Wrong AAGUID attested passkey is refused.
	opts = beginWebAuthnEnrollment(t, b, "passkey", map[string]any{"password": password})
	wrongModel := maker.Key(testOtherKeyAAGUID)
	wrongModel.Origin = "http://localhost"
	b.PostJSON("/user/authenticators/passkey/confirm", map[string]any{
		"credential": wrongModel.Register(t, opts),
	}).AssertUnprocessable().AssertJSONPath("errors.credential.0", keyNotAcceptedMsg)

	// Matching attested device-bound passkey enrolls cleanly.
	opts = beginWebAuthnEnrollment(t, b, "passkey", map[string]any{"password": password})
	attestedPasskey := maker.Key(testYubiKeyAAGUID)
	attestedPasskey.Origin = "http://localhost"
	b.PostJSON("/user/authenticators/passkey/confirm", map[string]any{
		"credential": attestedPasskey.Register(t, opts),
	}).AssertOK()

	// Signing in with the attested device-bound passkey alone (UV=true) elevates directly to AAL3.
	guest := client.NewBrowser()
	loginOpts := guest.GetJSON("/login/passkey/options").AssertOK().JSON[map[string]map[string]any]()["options"]
	guest.PostJSON("/login/passkey", map[string]any{
		"credential": attestedPasskey.Assert(t, loginOpts),
	}).AssertOK()
	guest.GetJSON("/vault").AssertNoContent()
}

// Keep unused errors import from drifting if tests evolve.
var _ = errors.Is
