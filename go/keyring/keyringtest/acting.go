package keyringtest

import (
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	"github.com/keyringphp/keyring/go/keyring"
	"github.com/keyringphp/keyring/go/keyring/internal/faked"
	"github.com/keyringphp/keyring/go/keyring/totp"
)

// verifiedKey is where Keyring keeps what a session proved, as the PHP
// package's SessionAssurance::KEY.
const verifiedKey = "keyring.verified"

// Proofs is what a session pretends to have proved, and when, for
// [Keyring.ActingAs] and [Keyring.WithProofs]: the PHP package's
// withAssurance(), verifiedWith() and freshAt() chained. The zero Proofs is
// a password, just now: AAL1, as the PHP package's level starts.
//
//	anHourAgo := client.Now().Add(-time.Hour)
//	kt.ActingAs(&user, keyringtest.Assurance(keyring.AAL2).FreshAt(anHourAgo)).
//		DeleteJSON("/account").AssertStatus(423)
type Proofs struct {
	level keyring.Level
	set   bool
	with  []Authenticator
	at    *time.Time
}

// Assurance is enough to reach the level: a password for AAL1, a password
// and an authenticator app's code for AAL2, and an attested security key
// that verified the user for AAL3, as the PHP package's withAssurance().
// Level 0 proves nothing.
func Assurance(level keyring.Level) Proofs {
	return Proofs{level: level, set: true}
}

// VerifiedWith is the password and each of these authenticators, for code
// that looks up which authenticator a session verified, such as a confirm
// of an email change for an established second factor, as the PHP
// package's verifiedWith(). The level is whatever they reach, so a
// password and an app give AAL2.
func VerifiedWith(authenticators ...Authenticator) Proofs {
	return Proofs{level: keyring.AAL1, set: true, with: slices.Clone(authenticators)}
}

// FreshAt has it all proved at this time, which matters for a fresh
// verification, as the PHP package's freshAt(). Without it, it was proved
// as the session is made.
func (p Proofs) FreshAt(at time.Time) Proofs {
	p.at = &at

	return p
}

// ActingAs returns a copy of the client whose requests run signed in as
// user, as laraveltest's ActingAs, with a session that proved proofs, if
// given. A plain ActingAs(user) proves nothing, so routes behind
// [keyring.RequireFreshVerification], Keyring's own routes for managing
// sign-in methods among them, ask for a step-up: a JSON request gets a
// 423, and any other is sent to the confirm page.
//
// The session is the client's, and every client [laraveltest.New] made
// shares it, as laraveltest's WithSession does.
func (k *Keyring[U]) ActingAs(user *U, proofs ...Proofs) *laraveltest.Client {
	k.t.Helper()

	client := k.client.ActingAs(user)
	for _, p := range proofs {
		client = k.WithProofs(client, p)
	}

	return client
}

// WithProofs starts a new session for client that proved proofs, as
// laraveltest's WithSession does, and returns client. Use it on a browser
// of its own, from [laraveltest.Client.NewBrowser].
func (k *Keyring[U]) WithProofs(client *laraveltest.Client, proofs Proofs) *laraveltest.Client {
	k.t.Helper()

	return client.WithSession(k.Session(proofs))
}

// Session is the session values that hold proofs, as Keyring keeps them,
// for laraveltest's WithSession.
func (k *Keyring[U]) Session(proofs Proofs) map[string]any {
	k.t.Helper()

	at := date.Now(k.client.Context()).Unix()
	if proofs.at != nil {
		at = proofs.at.Unix()
	}
	password := map[string]any{"factor": "password", "authenticator": nil, "categories": []string{keyring.Knowledge}, "phishing_resistant": false, "at": at, "device_bound": false, "attested": false}

	verified := map[string]any{}
	switch {
	case len(proofs.with) > 0:
		verified["password"] = password
		for _, a := range proofs.with {
			proof, err := faked.Proof(k.client.Context(), k.k, a.ID, at)
			if err != nil {
				k.t.Fatal(err)
			}
			if proof == nil {
				k.t.Fatalf("keyringtest: the authenticator %q isn't confirmed, so it proves nothing", a.ID)
			}
			verified[a.ID] = proof
		}
	case !proofs.set || proofs.level == keyring.AAL1:
		verified["password"] = password
	case proofs.level == keyring.AAL2:
		verified["password"] = password
		verified["totp"] = map[string]any{"factor": "totp", "authenticator": nil, "categories": []string{keyring.Possession}, "phishing_resistant": false, "at": at, "device_bound": false, "attested": false}
	case proofs.level >= keyring.AAL3:
		verified["security-key"] = map[string]any{"factor": "security-key", "authenticator": nil, "categories": []string{keyring.Possession, keyring.Inherence}, "phishing_resistant": true, "at": at, "device_bound": true, "attested": true}
	}

	return map[string]any{verifiedKey: verified}
}

// TOTPCode is the code an authenticator app would show now on the
// application's clock, with the digest it was set up with, as the PHP
// package's totpCode(). step moves the time on by that many 30 second
// steps. Each code works once, as in real life, so to use the same app
// again in a test, travel 30 seconds or pass a later step. It fails the
// test for anything but an authenticator app.
func (k *Keyring[U]) TOTPCode(a Authenticator, step int64) string {
	k.t.Helper()

	if a.Factor != "totp" || a.Secret == "" {
		k.t.Fatalf("keyringtest: only an authenticator app has codes, and %q is a %s", a.ID, a.Factor)
	}
	code, ok := TOTPCodeFor(a.Secret, a.Algorithm, k.client.Now(), step)
	if !ok {
		k.t.Fatalf("keyringtest: the authenticator app %q's secret isn't base32", a.ID)
	}

	return code
}

// TOTPCodeFor is the code an authenticator app set up with this base32
// secret would show at now, step steps of 30 seconds on, with this digest
// (SHA-1 when it's empty), and false when the secret isn't base32.
func TOTPCodeFor(secret string, algorithm totp.Algorithm, now time.Time, step int64) (string, bool) {
	key, ok := totp.Key(secret)
	if !ok {
		return "", false
	}
	if algorithm == "" {
		algorithm = totp.SHA1
	}

	return totp.Code(key, algorithm, totp.Timestep(now)+step), true
}

// Errors is the validation errors a response gave, by field.
type Errors map[string][]string

// ErrorsOf is the validation errors a response gave, as the PHP package's
// sessionErrors(): in the body of a 422 for a request that wants JSON, or
// flashed to the session's default bag on the redirect a browser gets.
// webtest's AssertInvalid and AssertInvalidMessage check them too; this
// reads them, to compare two responses' errors, say.
func ErrorsOf(res *webtest.Response) Errors {
	errors := Errors{}
	if res.Status == http.StatusUnprocessableEntity {
		var body struct {
			Errors map[string][]string `json:"errors"`
		}
		if json.Unmarshal([]byte(res.Body), &body) == nil {
			for field, messages := range body.Errors {
				errors[field] = messages
			}
		}

		return errors
	}

	sent := res
	if len(res.Redirects) > 0 {
		sent = res.Redirects[0]
	}
	if sent.Request != nil && sent.Request.HasSession() {
		for field, messages := range sent.Request.Session().Errors("").All() {
			errors[field] = messages
		}
	}

	return errors
}

// First is the field's first message, or "", as a MessageBag's first().
func (e Errors) First(field string) string {
	if messages := e[field]; len(messages) > 0 {
		return messages[0]
	}

	return ""
}
