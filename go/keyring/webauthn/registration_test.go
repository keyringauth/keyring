package webauthn

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

// attest is the key's answer to creation options with a "none"
// attestation, with change made to the client data and the attestation
// object's fields (as CBOR, written in order).
func (k *virtualKey) attest(t *testing.T, creation Creation, change func(data map[string]any), object func(authData []byte) []byte) map[string]any {
	t.Helper()

	data := map[string]any{"type": "webauthn.create", "challenge": creation.Challenge, "origin": testOrigin, "crossOrigin": false}
	if change != nil {
		change(data)
	}
	clientData, _ := json.Marshal(data)

	hash := sha256.Sum256([]byte(creation.RPID))
	authData := slices.Concat(hash[:], []byte{k.flags | flagAttested}, binary.BigEndian.AppendUint32(nil, 0),
		make([]byte, 16), binary.BigEndian.AppendUint16(nil, uint16(len(k.id))), k.id, k.cose(t))

	var encoded []byte
	if object != nil {
		encoded = object(authData)
	} else {
		encoded = noneObject(authData)
	}

	return map[string]any{
		"id": Encode(k.id), "rawId": Encode(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": Encode(clientData), "attestationObject": Encode(encoded), "transports": []any{"internal", "hybrid"}},
	}
}

// noneObject is {"fmt": "none", "attStmt": {}, "authData": authData}.
func noneObject(authData []byte) []byte {
	return slices.Concat([]byte{0xa3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x59},
		binary.BigEndian.AppendUint16(nil, uint16(len(authData))), authData)
}

func testCreation() Creation {
	return Creation{Challenge: testOptions("required").Challenge, RPID: testRPID, UserVerification: "required", Algorithms: []int64{ES256, EdDSA}}
}

func TestANoneAttestationRegistersTheKey(t *testing.T) {
	key := newKey(t, ES256)
	creation := testCreation()

	registered, err := testParty().VerifyRegistration(key.attest(t, creation, nil, nil), creation)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(registered.ID, key.id) || !slices.Equal(registered.PublicKey, key.cose(t)) || !registered.UserVerified || registered.BackupEligible || !slices.Equal(registered.Transports, []string{"internal", "hybrid"}) || len(registered.AAGUID) != 16 {
		t.Fatalf("%+v", registered)
	}
}

func TestARegistrationThatFailsACheckIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		before func(k *virtualKey, c *Creation)
		data   func(map[string]any)
		object func([]byte) []byte
		after  func(c *Creation)
	}{
		"an assertion's type":    {data: func(d map[string]any) { d["type"] = "webauthn.get" }},
		"another challenge":      {after: func(c *Creation) { c.Challenge = Encode([]byte("another")) }},
		"another origin":         {data: func(d map[string]any) { d["origin"] = "https://evil.example" }},
		"from another page":      {data: func(d map[string]any) { d["crossOrigin"] = true }},
		"another relying party":  {after: func(c *Creation) { c.RPID = "evil.example" }},
		"no user present":        {before: func(k *virtualKey, _ *Creation) { k.flags = flagUserVerified }},
		"no user verified":       {before: func(k *virtualKey, _ *Creation) { k.flags = flagUserPresent }},
		"backed up, ineligible":  {before: func(k *virtualKey, _ *Creation) { k.flags |= flagBackedUp }},
		"an algorithm not asked": {after: func(c *Creation) { c.Algorithms = []int64{EdDSA} }},
		"another format": {object: func(authData []byte) []byte {
			object := noneObject(authData)
			copy(object[5:9], "pack")

			return object
		}},
		"a statement in a none": {object: func(authData []byte) []byte {
			object := noneObject(authData)

			return slices.Concat(object[:18], []byte{0xa1, 0x01, 0x01}, object[19:])
		}},
		"more after the object": {object: func(authData []byte) []byte { return append(noneObject(authData), 0) }},
		"no credential": {object: func(authData []byte) []byte {
			short := slices.Clone(authData[:37])
			short[32] &^= flagAttested

			return noneObject(short)
		}},
	} {
		key := newKey(t, ES256)
		creation := testCreation()
		if c.before != nil {
			c.before(key, &creation)
		}
		answer := key.attest(t, creation, c.data, c.object)
		if c.after != nil {
			c.after(&creation)
		}

		if _, err := testParty().VerifyRegistration(answer, creation); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestARegistrationWhoseIDIsntTheAttestedCredentialIsRefused(t *testing.T) {
	key := newKey(t, ES256)
	creation := testCreation()
	answer := key.attest(t, creation, nil, nil)
	other := Encode([]byte("another credential altogether"))
	answer["id"], answer["rawId"] = other, other

	if _, err := testParty().VerifyRegistration(answer, creation); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestARegistrationWithAKeyTheSiteDoesntTakeIsRefused(t *testing.T) {
	key := newKey(t, RS256)
	creation := testCreation()
	creation.Algorithms = nil // ES256 and RS256, as webauthn-lib takes none

	// RS256 offered, but not among the site's algorithms.
	if _, err := testParty().VerifyRegistration(key.attest(t, creation, nil, nil), creation); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}

	rp := testParty()
	rp.Algorithms = append(rp.Algorithms, RS256)
	if _, err := rp.VerifyRegistration(key.attest(t, creation, nil, nil), creation); err != nil {
		t.Fatal(err)
	}
}

func TestAnMLDSAKeyRegistersAtEachLevelOnlyWhereItsAsked(t *testing.T) {
	rp := testParty()
	rp.Algorithms = append(rp.Algorithms, MLDSA44, MLDSA65, MLDSA87)

	for _, algorithm := range []int64{MLDSA44, MLDSA65, MLDSA87} {
		key := newKey(t, algorithm)
		creation := testCreation()
		if _, err := rp.VerifyRegistration(key.attest(t, creation, nil, nil), creation); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s registered where the options didn't ask for it: %v", AlgorithmName(algorithm), err)
		}

		creation.Algorithms = []int64{algorithm, ES256}
		registered, err := rp.VerifyRegistration(key.attest(t, creation, nil, nil), creation)
		if err != nil || !slices.Equal(registered.PublicKey, key.cose(t)) {
			t.Errorf("%s: %v", AlgorithmName(algorithm), err)
		}

		// Asked for, but not among the site's algorithms.
		if _, err := testParty().VerifyRegistration(key.attest(t, creation, nil, nil), creation); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s registered where the site doesn't take it: %v", AlgorithmName(algorithm), err)
		}
	}
}

func TestARegistrationWithAnEmptyCredentialIDIsRefused(t *testing.T) {
	key := newKey(t, ES256)
	key.id = []byte{}
	creation := testCreation()

	if _, err := testParty().VerifyRegistration(key.attest(t, creation, nil, nil), creation); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestARegistrationWithASmallOrderEd25519KeyIsRefused(t *testing.T) {
	key := newKey(t, EdDSA)
	creation := testCreation()
	answer := key.attest(t, creation, nil, func(authData []byte) []byte {
		// The identity point in place of the key's x, which ends the data.
		return noneObject(slices.Concat(authData[:len(authData)-32], identityPoint()))
	})

	if _, err := testParty().VerifyRegistration(answer, creation); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

// withExtension is authenticator data with the extensions flag set and
// {1: n zero bytes} as its extensions, so it reads but is n + 7 bytes
// longer.
func withExtension(authData []byte, n int) []byte {
	data := slices.Clone(authData)
	data[32] |= flagExtensions

	return slices.Concat(data, []byte{0xa1, 0x01, 0x5a}, binary.BigEndian.AppendUint32(nil, uint32(n)), make([]byte, n))
}

// longNoneObject is noneObject for authenticator data of any length.
func longNoneObject(authData []byte) []byte {
	return slices.Concat([]byte{0xa3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x5a},
		binary.BigEndian.AppendUint32(nil, uint32(len(authData))), authData)
}

func TestAnAttestationObjectOverTheLimitIsRefused(t *testing.T) {
	creation := testCreation()
	key := newKey(t, ES256)
	sized := func(extra int) map[string]any {
		return key.attest(t, creation, nil, func(authData []byte) []byte {
			return longNoneObject(withExtension(authData, LongestData-len(longNoneObject(authData))-7+extra))
		})
	}

	// LongestData bytes long, it registers.
	if _, err := testParty().VerifyRegistration(sized(0), creation); err != nil {
		t.Fatal(err)
	}

	// A byte over, it's refused, though it would read otherwise.
	if _, err := testParty().VerifyRegistration(sized(1), creation); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}
