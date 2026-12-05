package webauthn

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"testing"
)

func TestARightAnswerFromEachAlgorithmPasses(t *testing.T) {
	rp := testParty()
	rp.Algorithms = append(rp.Algorithms, RS256, MLDSA44, MLDSA65, MLDSA87)

	for _, algorithm := range []int64{ES256, EdDSA, RS256, MLDSA44, MLDSA65, MLDSA87} {
		key := newKey(t, algorithm)
		options := testOptions("required")

		a := parsed(t, key.answer(t, options, nil))
		if err := rp.VerifyAssertion(a, options, key.credential(t)); err != nil {
			t.Errorf("%s: %v", AlgorithmName(algorithm), err)
		}
		if !a.UserVerified() || a.BackupEligible() || a.BackedUp() || a.SignCount() != 1 {
			t.Errorf("%s: the flags read as verified %v, eligible %v, backed up %v, count %d", AlgorithmName(algorithm), a.UserVerified(), a.BackupEligible(), a.BackedUp(), a.SignCount())
		}
	}
}

func TestAnES256SignatureMayComeAsRAndS(t *testing.T) {
	key := newKey(t, ES256)
	key.rawSignature = true
	options := testOptions("required")

	if err := testParty().VerifyAssertion(parsed(t, key.answer(t, options, nil)), options, key.credential(t)); err != nil {
		t.Fatal(err)
	}
}

func TestAnAnswerIsReadAsJSONOrAsJSONInAString(t *testing.T) {
	key := newKey(t, ES256)
	answer := key.answer(t, testOptions("required"), nil)
	text, _ := json.Marshal(answer)

	a := parsed(t, string(text))
	if string(a.RawID) != string(key.id) {
		t.Errorf("the ID read as %q", a.RawID)
	}

	for name, credential := range map[string]any{"not JSON": "not json", "a list": []any{}, "a number": 1.0, "nothing": nil} {
		if _, err := ParseAssertion(credential); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// changed is a copy of a fresh answer with change made to it.
func changed(t *testing.T, change func(answer, response map[string]any)) map[string]any {
	t.Helper()

	answer := newKey(t, ES256).answer(t, testOptions("required"), nil)
	change(answer, answer["response"].(map[string]any))

	return answer
}

func TestAnswersThatCantBeReadAreInvalid(t *testing.T) {
	for name, change := range map[string]func(answer, response map[string]any){
		"another type":                 func(a, _ map[string]any) { a["type"] = "password" },
		"no type":                      func(a, _ map[string]any) { delete(a, "type") },
		"an id that isn't the raw ID":  func(a, _ map[string]any) { a["id"] = Encode([]byte("someone else")) },
		"a padded id":                  func(a, _ map[string]any) { a["id"] = a["id"].(string) + "=" },
		"an id that isn't text":        func(a, _ map[string]any) { a["id"] = 1.0 },
		"no response":                  func(a, _ map[string]any) { delete(a, "response") },
		"an attestation":               func(_, r map[string]any) { r["attestationObject"] = "o2NmbXRkbm9uZQ" },
		"no signature":                 func(_, r map[string]any) { delete(r, "signature") },
		"a signature that isn't text":  func(_, r map[string]any) { r["signature"] = []any{} },
		"authenticator data not b64":   func(_, r map[string]any) { r["authenticatorData"] = "not base64!" },
		"client data with padding":     func(_, r map[string]any) { r["clientDataJSON"] = r["clientDataJSON"].(string) + "==" },
		"client data that isn't JSON":  func(_, r map[string]any) { r["clientDataJSON"] = Encode([]byte("{")) },
		"client data as a list":        func(_, r map[string]any) { r["clientDataJSON"] = Encode([]byte("[]")) },
		"a user handle that is a list": func(_, r map[string]any) { r["userHandle"] = []any{} },
		"a user handle not base64":     func(_, r map[string]any) { r["userHandle"] = "%%%" },
		"authenticator data too short": func(_, r map[string]any) { r["authenticatorData"] = Encode(make([]byte, 36)) },
		"authenticator data with more": func(_, r map[string]any) {
			data, _ := DecodeNoPadding(r["authenticatorData"].(string))
			r["authenticatorData"] = Encode(append(data, 0))
		},
		"extensions flagged but missing": func(_, r map[string]any) {
			data, _ := DecodeNoPadding(r["authenticatorData"].(string))
			data[32] |= flagExtensions
			r["authenticatorData"] = Encode(data)
		},
		"a credential flagged but missing": func(_, r map[string]any) {
			data, _ := DecodeNoPadding(r["authenticatorData"].(string))
			data[32] |= flagAttested
			r["authenticatorData"] = Encode(data)
		},
	} {
		if _, err := ParseAssertion(changed(t, change)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAuthenticatorDataOverTheLimitIsRefused(t *testing.T) {
	sized := func(extra int) map[string]any {
		return changed(t, func(_, r map[string]any) {
			data, _ := DecodeNoPadding(r["authenticatorData"].(string))
			r["authenticatorData"] = Encode(withExtension(data, LongestData-len(data)-7+extra))
		})
	}

	if _, err := ParseAssertion(sized(0)); err != nil {
		t.Fatalf("LongestData bytes: %v", err)
	}
	if _, err := ParseAssertion(sized(1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a byte over: %v", err)
	}
}

func TestExtensionsInTheAuthenticatorDataAreRead(t *testing.T) {
	answer := changed(t, func(_, r map[string]any) {
		data, _ := DecodeNoPadding(r["authenticatorData"].(string))
		data[32] |= flagExtensions
		// {"credProtect": 1}
		r["authenticatorData"] = Encode(append(data, 0xa1, 0x6b, 'c', 'r', 'e', 'd', 'P', 'r', 'o', 't', 'e', 'c', 't', 0x01))
	})

	parsed(t, answer)
}

func TestAPaddedOrMissingUserHandleIsRead(t *testing.T) {
	for name, handle := range map[string]any{"padded": "dXNlcg==", "empty": "", "null": nil} {
		parsed(t, changed(t, func(_, r map[string]any) { r["userHandle"] = handle }))
		_ = name
	}
}

func TestClientDataIsReadAsWebauthnLibReadsIt(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"no type":                     func(d map[string]any) { delete(d, "type") },
		"an empty type":               func(d map[string]any) { d["type"] = "" },
		"no challenge":                func(d map[string]any) { delete(d, "challenge") },
		"a challenge that isn't text": func(d map[string]any) { d["challenge"] = 1 },
		"a padded challenge":          func(d map[string]any) { d["challenge"] = "AAAA====" },
		"no origin":                   func(d map[string]any) { delete(d, "origin") },
		"crossOrigin as text":         func(d map[string]any) { d["crossOrigin"] = "false" },
		"topOrigin as a number":       func(d map[string]any) { d["topOrigin"] = 1 },
		"tokenBinding as text":        func(d map[string]any) { d["tokenBinding"] = "present" },
		"tokenBinding of no status":   func(d map[string]any) { d["tokenBinding"] = map[string]any{} },
		"tokenBinding present, no id": func(d map[string]any) { d["tokenBinding"] = map[string]any{"status": "present"} },
	} {
		key := newKey(t, ES256)
		if _, err := ParseAssertion(key.answer(t, testOptions("required"), change)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}

	key := newKey(t, ES256)
	parsed(t, key.answer(t, testOptions("required"), func(d map[string]any) {
		d["tokenBinding"] = map[string]any{"status": "supported"}
		d["crossOrigin"] = nil
	}))
}

func TestAnAnswerFromAnotherPageIsMarked(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"crossOrigin":      func(d map[string]any) { d["crossOrigin"] = true },
		"a topOrigin":      func(d map[string]any) { d["topOrigin"] = "https://evil.example" },
		"a null topOrigin": func(d map[string]any) { d["topOrigin"] = nil },
	} {
		key := newKey(t, ES256)
		if !parsed(t, key.answer(t, testOptions("required"), change)).FromAnotherPage() {
			t.Errorf("%s isn't marked", name)
		}
	}

	for name, change := range map[string]func(map[string]any){
		"no crossOrigin":    func(d map[string]any) { delete(d, "crossOrigin") },
		"crossOrigin false": nil,
	} {
		key := newKey(t, ES256)
		if parsed(t, key.answer(t, testOptions("required"), change)).FromAnotherPage() {
			t.Errorf("%s is marked", name)
		}
	}
}

func TestEachCheckRefusesAWrongAnswer(t *testing.T) {
	type setup struct {
		options    RequestOptions
		credential Credential
		rp         RelyingParty
	}

	for name, c := range map[string]struct {
		before func(k *virtualKey)
		data   func(map[string]any)
		after  func(s *setup)
	}{
		"options naming other keys": {after: func(s *setup) {
			s.options.AllowCredentials = []Descriptor{{Type: "public-key", ID: Encode([]byte("another"))}}
		}},
		"another user's handle":    {after: func(s *setup) { s.credential.UserHandle = []byte("someone else") }},
		"a registration's type":    {data: func(d map[string]any) { d["type"] = "webauthn.create" }},
		"another type":             {data: func(d map[string]any) { d["type"] = "payment.get" }},
		"another challenge":        {data: func(d map[string]any) { d["challenge"] = Encode([]byte("another challenge")) }},
		"another origin":           {data: func(d map[string]any) { d["origin"] = "https://evil.example" }},
		"a subdomain":              {data: func(d map[string]any) { d["origin"] = "https://www.example.com" }},
		"another scheme":           {data: func(d map[string]any) { d["origin"] = "http://example.com" }},
		"another port":             {data: func(d map[string]any) { d["origin"] = "https://example.com:8443" }},
		"an uppercase scheme":      {data: func(d map[string]any) { d["origin"] = "HTTPS://example.com" }},
		"an uppercase host":        {data: func(d map[string]any) { d["origin"] = "https://EXAMPLE.com" }},
		"an origin that isn't one": {data: func(d map[string]any) { d["origin"] = "example.com" }},
		// Inside another page's frame, which no caller has to remember.
		"from inside another page": {data: func(d map[string]any) { d["crossOrigin"] = true }},
		"under another page":       {data: func(d map[string]any) { d["topOrigin"] = "https://evil.example" }},
		"under a null top page":    {data: func(d map[string]any) { d["topOrigin"] = nil }},
		"another relying party": {after: func(s *setup) {
			s.options.RPID = "evil.example"
		}},
		"no user present":       {before: func(k *virtualKey) { k.flags = flagUserVerified }},
		"no user verified":      {before: func(k *virtualKey) { k.flags = flagUserPresent }},
		"backed up, ineligible": {before: func(k *virtualKey) { k.flags |= flagBackedUp }},
		"another key's signature": {after: func(s *setup) {
			s.credential.PublicKey = newKey(t, ES256).cose(t)
		}},
		"an algorithm not taken": {after: func(s *setup) { s.rp.Algorithms = []int64{EdDSA} }},
		"a key that can't be read": {after: func(s *setup) {
			s.credential.PublicKey = []byte("not a key")
		}},
		"eligibility that changed": {after: func(s *setup) {
			eligible := true
			s.credential.BackupEligible = &eligible
		}},
		"eligibility that changed the other way": {
			before: func(k *virtualKey) { k.flags |= flagBackupEligible },
			after: func(s *setup) {
				ineligible := false
				s.credential.BackupEligible = &ineligible
			},
		},
	} {
		key := newKey(t, ES256)
		if c.before != nil {
			c.before(key)
		}
		s := setup{options: testOptions("required"), credential: key.credential(t), rp: testParty()}
		answer := key.answer(t, s.options, c.data)
		if c.after != nil {
			c.after(&s)
		}

		a, err := ParseAssertion(answer)
		if err == nil {
			err = s.rp.VerifyAssertion(a, s.options, s.credential)
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOptionsNamingTheKeyTakeIt(t *testing.T) {
	key := newKey(t, ES256)
	options := testOptions("preferred")
	options.AllowCredentials = []Descriptor{{Type: "public-key", ID: Encode([]byte("another"))}, {Type: "public-key", ID: Encode(key.id)}}

	if err := testParty().VerifyAssertion(parsed(t, key.answer(t, options, nil)), options, key.credential(t)); err != nil {
		t.Fatal(err)
	}
}

func TestPreferredVerificationTakesAKeyThatOnlySawTheUser(t *testing.T) {
	key := newKey(t, ES256)
	key.flags = flagUserPresent
	options := testOptions("preferred")

	a := parsed(t, key.answer(t, options, nil))
	if err := testParty().VerifyAssertion(a, options, key.credential(t)); err != nil {
		t.Fatal(err)
	}
	if a.UserVerified() {
		t.Error("the answer reads as user verified")
	}
}

func TestAnAnswerNamingNoUserHandleIsCheckedAgainstTheKey(t *testing.T) {
	key := newKey(t, ES256)
	options := testOptions("required")
	answer := key.answer(t, options, nil)
	answer["response"].(map[string]any)["userHandle"] = nil

	if err := testParty().VerifyAssertion(parsed(t, answer), options, key.credential(t)); err != nil {
		t.Fatal(err)
	}
}

func TestACountThatDidntGoUpIsACounterError(t *testing.T) {
	key := newKey(t, ES256)
	options := testOptions("required")
	credential := key.credential(t)

	// The key says 1, which the server has seen.
	credential.Counter = 1
	err := testParty().VerifyAssertion(parsed(t, key.answer(t, options, nil)), options, credential)
	if !errors.Is(err, ErrCounter) {
		t.Fatalf("a repeated count: %v", err)
	}

	// The same once it's lower, past what uint32 holds as PHP keeps it.
	credential.Counter = math.MaxUint32 + 1
	if err := testParty().VerifyAssertion(parsed(t, key.answer(t, options, nil)), options, credential); !errors.Is(err, ErrCounter) {
		t.Fatalf("a lower count: %v", err)
	}

	// A wrong signature with a low count is just wrong: only the key can
	// say it's a copy.
	credential.PublicKey = newKey(t, ES256).cose(t)
	if err := testParty().VerifyAssertion(parsed(t, key.answer(t, options, nil)), options, credential); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a wrong signature: %v", err)
	}
}

func TestACountThatStaysAtZeroIsFine(t *testing.T) {
	key := newKey(t, ES256)
	key.counter = math.MaxUint32 // the next answer wraps to 0
	options := testOptions("required")

	if err := testParty().VerifyAssertion(parsed(t, key.answer(t, options, nil)), options, key.credential(t)); err != nil {
		t.Fatal(err)
	}
}

func TestAShortRSAKeyIsRefused(t *testing.T) {
	key := newKey(t, RS256)
	options := testOptions("required")
	rp := testParty()
	rp.Algorithms = []int64{RS256}
	rp.MinimumRSABits = 3072

	if err := rp.VerifyAssertion(parsed(t, key.answer(t, options, nil)), options, key.credential(t)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a 2048 bit key with 3072 asked: %v", err)
	}

	// Never shorter than 2048, whatever is asked.
	rp.MinimumRSABits = 1024
	if !rp.Takes(PublicKey{Algorithm: RS256, key: key.signer.Public()}) {
		t.Fatal("a 2048 bit key isn't taken")
	}
	short, err := ParsePublicKey(slices.Concat([]byte{0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x58, 0x80, 0x80}, make([]byte, 127), []byte{0x21, 0x43, 1, 0, 1}))
	if err != nil || rp.Takes(short) {
		t.Fatalf("a 1024 bit key: %v, taken %v", err, rp.Takes(short))
	}
}

func TestAU2FKeySignsOverTheOrigin(t *testing.T) {
	key := newKey(t, ES256)
	point, _ := key.signer.Public().(interface{ Bytes() ([]byte, error) }).Bytes()
	options := testOptions("required")
	// Hashed as a U2F key's are: the origin in place of the relying party.
	options.RPID = testOrigin
	answer := key.answer(t, options, nil)
	options.RPID = testRPID

	credential := key.credential(t)
	credential.PublicKey = point
	if err := testParty().VerifyAssertion(parsed(t, answer), options, credential); err != nil {
		t.Fatal(err)
	}
}

func TestOriginsAreNormalizedAsWebauthnLibBuildsThem(t *testing.T) {
	for origin, want := range map[string]string{
		"https://example.com":          "https://example.com",
		"https://example.com:443":      "https://example.com",
		"http://localhost:80/path?q=1": "http://localhost",
		"http://localhost:8000":        "http://localhost:8000",
		"http://[::1]:8000":            "http://[::1]:8000",
	} {
		if got, ok := NormalizeOrigin(origin, false); !ok || got != want {
			t.Errorf("%s is %q, want %q", origin, got, want)
		}
	}

	for _, origin := range []string{"", "example.com", "https://", "mailto:a@example.com", "https://example.com:99999", "HTTPS://example.com"} {
		if got, ok := NormalizeOrigin(origin, false); ok {
			t.Errorf("%s is %q", origin, got)
		}
	}

	if got, ok := NormalizeOrigin("HTTPS://Example.COM", true); !ok || got != "https://example.com" {
		t.Errorf("a configured origin is %q", got)
	}
}
