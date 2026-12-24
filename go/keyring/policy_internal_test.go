package keyring

import (
	"slices"
	"testing"
	"time"
)

func TestARequirementIsBuiltAsThePHPPackagesIs(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		got  Requirement
		want requirement
	}{
		"the zero requirement is the default policy": {Requirement{}, aal2().ifEnrolled()},
		"AAL1":                    {AAL1.Requirement(), aal1()},
		"AAL2":                    {AAL2.Requirement(), aal2()},
		"AAL3":                    {AAL3.Requirement(), aal3()},
		"a level under AAL1":      {Level(0).Requirement(), aal1()},
		"a level over AAL3":       {Level(7).Requirement(), aal3()},
		"if enrolled":             {AAL2.Requirement().IfEnrolled(), aal2().ifEnrolled()},
		"including":               {AAL1.Requirement().Including(Knowledge, Possession, Knowledge), aal1().including(knowledge, possession)},
		"phishing resistant":      {AAL2.Requirement().PhishingResistant(), aal2().phishingResistant()},
		"device bound":            {AAL2.Requirement().DeviceBound(), aal2().deviceBound()},
		"an attested key":         {AAL2.Requirement().AttestedKey(), aal3()},
		"factors, at least one":   {RequireFactors(0), aal1()},
		"two factors of any kind": {RequireFactors(2), func() requirement { r := aal1(); r.Factors = 2; return r }()},
		"steps, at least one":     {RequireSteps(0), func() requirement { r := aal1(); r.Steps = 1; return r }()},
		"no downgrade but for codes": {AAL2.Requirement().NoDowngrade(), func() requirement {
			r := aal2()
			r.NoDowngrade, r.DowngradeExceptions = true, []string{"recovery"}
			return r
		}()},
		"no downgrade at all": {AAL2.Requirement().NoDowngradeExcept(), func() requirement { r := aal2(); r.NoDowngrade, r.DowngradeExceptions = true, []string{}; return r }()},
	} {
		t.Run(name, func(t *testing.T) {
			if got := test.got.internal(); !got.same(test.want) {
				t.Errorf("got %+v, want %+v", got, test.want)
			}
		})
	}

	// Each method returns a changed copy.
	base := AAL1.Requirement().Including(Knowledge)
	_ = base.Including(Possession)
	if !slices.Equal(base.internal().Categories, []string{knowledge}) {
		t.Errorf("a change reached the requirement it was made from: %+v", base.internal())
	}
}

func TestAVerificationReadsBackAsItWasKept(t *testing.T) {
	t.Parallel()

	id := "app"
	kept := verification{Factor: "totp", Authenticator: &id, Categories: []string{possession}, PhishingResistant: true, DeviceBound: true, Attested: true, At: 1_700_000_000}
	public := verificationOf(kept)
	if public.AuthenticatorID != "app" || !public.At.Equal(time.Unix(1_700_000_000, 0)) {
		t.Errorf("read as %+v", public)
	}
	if back := public.internal(); back.Factor != kept.Factor || *back.Authenticator != id || back.At != kept.At || !back.PhishingResistant || !back.DeviceBound || !back.Attested {
		t.Errorf("kept again as %+v", back)
	}

	// The password has no row, and a time not known stays unknown.
	password := verificationOf(verification{Factor: "password", Categories: []string{knowledge}})
	if password.AuthenticatorID != "" || !password.At.IsZero() || password.internal().Authenticator != nil || password.internal().At != 0 {
		t.Errorf("the password read as %+v", password)
	}
	if !AAL1.Requirement().IsMetBy([]Verification{password}) || AAL2.Requirement().IsMetBy([]Verification{password}) {
		t.Error("a password alone is AAL1 and nothing more")
	}
}

func TestNoDowngradeAsksForAKeyOnlyOnceTheAccountHasAnEstablishedOne(t *testing.T) {
	t.Parallel()

	now := time.Now()
	cfg := Config{EstablishedAfter: 7 * 24 * time.Hour}
	old := now.AddDate(0, 0, -30)
	recent := now
	password := authenticator{ID: "password", Factor: "password", virtual: true}
	totp := authenticator{ID: "app", Factor: "totp", CreatedAt: &old}
	asked := aal2().ifEnrolled()
	asked.NoDowngrade, asked.DowngradeExceptions = true, []string{"recovery"}

	established := authenticator{ID: "key", Factor: "passkey", CreatedAt: &old, verifiesUser: true}
	u := userKeyring{cfg: cfg, now: now, all: []authenticator{password, totp, established}}
	got := applyPolicy(asked, u, false)
	if !got.PhishingResistant || !slices.Equal(got.PhishingResistanceExceptions, []string{"recovery"}) {
		t.Errorf("with an established key it asks %+v", got)
	}

	added := authenticator{ID: "key", Factor: "passkey", CreatedAt: &recent, verifiesUser: true}
	u = userKeyring{cfg: cfg, now: now, all: []authenticator{password, totp, added}}
	if got := applyPolicy(asked, u, false); got.PhishingResistant {
		t.Errorf("with a key added a moment ago it asks %+v", got)
	}

	// Asked to be reachable, a policy that isn't for those who have what
	// it asks only is brought down to what they can prove.
	u = userKeyring{cfg: cfg, now: now, all: []authenticator{password, totp}}
	if got := applyPolicy(aal3(), u, true); got.AttestedKey || got.Factors != 2 {
		t.Errorf("reachable, AAL3 for a password and an app is %+v", got)
	}
	if got := applyPolicy(aal3(), u, false); !got.AttestedKey {
		t.Errorf("unreachable, AAL3 is %+v", got)
	}
}
