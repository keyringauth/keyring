package keyring_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/webauthn"
)

// virtualPasskey is a software passkey for the tests: a P-256 key pair that
// answers options as a platform authenticator does, with real ES256
// signatures, as contract/src/passkey.ts does.
type virtualPasskey struct {
	id      []byte
	key     *ecdsa.PrivateKey
	handle  []byte
	counter uint32
	// flags are what the key says it did: user present and verified to
	// start.
	flags byte
	// origin is the page it says asked: APP_URL's, the test
	// application's, to start.
	origin string
	// countStaysZero sends 0 each time, as a synced passkey does.
	countStaysZero bool
	// rpID is the relying party it says it signed for, when it isn't the
	// options' rpId, as a passkey made for another site would.
	rpID string
}

const (
	flagPresent  = 0x01
	flagVerified = 0x04
	flagEligible = 0x08
	flagBackedUp = 0x10
)

func newPasskey(t testing.TB) *virtualPasskey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)

	return &virtualPasskey{id: id, key: key, flags: flagPresent | flagVerified, origin: "http://localhost"}
}

// credentialID is the key's credential ID as the table keeps it.
func (p *virtualPasskey) credentialID() string {
	return webauthn.Encode(p.id)
}

// add registers the key for the user, as the contract app's hook does, with
// change made to its record first, and returns the row's ID.
func (p *virtualPasskey) add(t testing.TB, client *laraveltest.Client, id int64, change func(record *keyring.PasskeyRecord)) string {
	t.Helper()

	handle, err := keyring.From[user](client.Context()).UserHandle(client.Context(), &user{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	p.handle = handle
	point, err := p.key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	record := keyring.PasskeyRecord{
		CredentialID: p.id, PublicKey: webauthn.ES256Key(point[1:33], point[33:]), UserHandle: handle,
		Transports: []string{"internal"}, UserVerified: true,
	}
	if change != nil {
		change(&record)
	}
	stored, err := record.JSON()
	if err != nil {
		t.Fatal(err)
	}
	// In the PHP package's order.
	meta := fmt.Sprintf(`{"user_verified":%t,"backup_eligible":%t,"backed_up":%t}`, record.UserVerified, record.BackupEligible, record.BackedUp)

	return addAuthenticator(t, client, id, db.Values{
		"factor": "passkey", "name": "Passkey", "credential_id": p.credentialID(), "public_key": stored,
		"sign_count": int64(record.Counter), "aaguid": "00000000-0000-0000-0000-000000000000",
		"transports": `["internal"]`, "meta": meta,
	})
}

// assert answers options as navigator.credentials.get() does, with change
// made to the client data before it's signed: the JSON
// PublicKeyCredential.toJSON() gives.
func (p *virtualPasskey) assert(t testing.TB, options map[string]any, change ...func(data map[string]any)) map[string]any {
	t.Helper()

	data := map[string]any{"type": "webauthn.get", "challenge": options["challenge"], "origin": p.origin, "crossOrigin": false}
	for _, c := range change {
		c(data)
	}
	clientData, _ := json.Marshal(data)

	if !p.countStaysZero {
		p.counter++
	}
	rpID, _ := options["rpId"].(string)
	if p.rpID != "" {
		rpID = p.rpID
	}
	hash := sha256.Sum256([]byte(rpID))
	authData := slices.Concat(hash[:], []byte{p.flags}, binary.BigEndian.AppendUint32(nil, p.counter))
	clientHash := sha256.Sum256(clientData)
	signed := sha256.Sum256(slices.Concat(authData, clientHash[:]))
	signature, err := ecdsa.SignASN1(rand.Reader, p.key, signed[:])
	if err != nil {
		t.Fatal(err)
	}

	return map[string]any{
		"id": p.credentialID(), "rawId": p.credentialID(), "type": "public-key", "authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON":    webauthn.Encode(clientData),
			"authenticatorData": webauthn.Encode(authData),
			"signature":         webauthn.Encode(signature),
			"userHandle":        webauthn.Encode(p.handle),
		},
		"clientExtensionResults": map[string]any{},
	}
}

// loginOptions asks for the options of a sign in with a passkey alone.
func loginOptions(t testing.TB, b *laraveltest.Client) map[string]any {
	t.Helper()

	return b.GetJSON("/login/passkey/options").AssertOK().JSON[map[string]map[string]any]()["options"]
}

// signInWithPasskey posts an answer to /login/passkey.
func signInWithPasskey(b *laraveltest.Client, credential any) *webtest.Response {
	return b.PostJSON("/login/passkey", map[string]any{"credential": credential})
}

// refusedPasskey asserts a passkey answer was refused as a wrong one is.
func refusedPasskey(t testing.TB, res *webtest.Response) {
	t.Helper()

	res.AssertUnprocessable().AssertJSONPath("errors.credential.0", "These credentials do not match our records.")
}

// challengeOptions are the options the challenge page sends for a passkey.
func challengeOptions(t testing.TB, b *laraveltest.Client, page string) map[string]any {
	t.Helper()

	res := b.GetJSON(page).AssertOK().AssertJSONPath("props.factor", "passkey")

	return res.JSON[struct {
		Props struct {
			Challenge struct {
				Options map[string]any `json:"options"`
			} `json:"challenge"`
		} `json:"props"`
	}]().Props.Challenge.Options
}

// storedPasskeyRow is a passkey's row as a test reads it.
type storedPasskeyRow struct {
	PublicKey  string  `db:"public_key"`
	SignCount  int64   `db:"sign_count"`
	Meta       *string `db:"meta"`
	LastUsedAt *string `db:"last_used_at"`
}

func storedPasskey(t testing.TB, client *laraveltest.Client, id string) (storedPasskeyRow, map[string]any) {
	t.Helper()

	row, err := db.SelectOne[storedPasskeyRow](client.Context(), "select public_key, sign_count, meta, cast(last_used_at as "+textCast(client.Context())+") as last_used_at from keyring_authenticators where id = ?", id)
	if err != nil {
		t.Fatal(err)
	}
	row.Meta = compactJSON(client.Context(), row.Meta)
	var record map[string]any
	if err := json.Unmarshal([]byte(row.PublicKey), &record); err != nil {
		t.Fatal(err)
	}

	return row, record
}

// editRecord changes a passkey's stored record, as another writer would.
func editRecord(t testing.TB, client *laraveltest.Client, id string, change func(record map[string]any)) {
	t.Helper()

	_, record := storedPasskey(t, client, id)
	change(record)
	encoded, _ := json.Marshal(record)
	setPublicKey(t, client, id, string(encoded))
}

func setPublicKey(t testing.TB, client *laraveltest.Client, id, publicKey string) {
	t.Helper()

	if _, err := db.Table("keyring_authenticators").Where("id", "=", id).Update(client.Context(), db.Values{"public_key": publicKey}); err != nil {
		t.Fatal(err)
	}
}

func TestThePasskeyOptionsAreAUsernamelessRequestForAVerifiedUser(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())

	options := loginOptions(t, browser(client, "Browser 1"))
	challenge, _ := webauthn.DecodeNoPadding(options["challenge"].(string))
	if len(challenge) != 32 || options["rpId"] != "localhost" || options["userVerification"] != "required" || options["timeout"] != 60000.0 {
		t.Errorf("the options are %v", options)
	}
	if allowed, ok := options["allowCredentials"].([]any); !ok || len(allowed) != 0 {
		t.Errorf("the options allow %v, want none named", options["allowCredentials"])
	}
}

func TestAPasskeyAloneSignsInAtAAL2AndItsRecordMovesOn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK().
		AssertJSONPath("status", "authenticated").
		AssertJSONPath("redirect", site("/dashboard"))

	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 2 {
		t.Fatalf("the sign in is %+v, want one session at AAL2", rows)
	}
	stored, record := storedPasskey(t, client, row)
	if stored.SignCount != 1 || record["counter"] != 1.0 || stored.LastUsedAt == nil {
		t.Errorf("the passkey is %+v, %v", stored, record)
	}
	if !sameJSON(client.Context(), text(stored.Meta), `{"user_verified":true,"backup_eligible":false,"backed_up":false}`) {
		t.Errorf("the meta is %s", text(stored.Meta))
	}
	assertTypes(t, events(t, client), "signed_in")
	if meta := *events(t, client)[0].Meta; meta != `{"factors":["passkey"]}` {
		t.Errorf("the sign in's meta is %s", meta)
	}
}

func TestAPasskeyThatVerifiedTheUserNeedsNoSecondFactor(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id, _ := userWithApp(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK().AssertJSONPath("status", "authenticated")
}

// A record exactly as the PHP package's contract app stored one, and as it
// stored it after one sign in: written back byte for byte the same.
func TestARecordThePHPPackageStoredSignsInAndIsWrittenBackAsPHPWritesIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	point, _ := key.key.PublicKey.Bytes()
	cose := webauthn.Encode(webauthn.ES256Key(point[1:33], point[33:]))
	php := func(counter string) string {
		return `{"publicKeyCredentialId":"` + key.credentialID() + `","type":"public-key","transports":["internal"],"attestationType":"none","trustPath":[],"aaguid":"00000000-0000-0000-0000-000000000000","credentialPublicKey":"` + cose + `","userHandle":"` + webauthn.Encode(key.handle) + `","counter":` + counter + `,"backupEligible":false,"backupStatus":false,"uvInitialized":true}`
	}
	setPublicKey(t, client, row, php("0"))
	b := browser(client, "Browser 1")

	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()

	if stored, _ := storedPasskey(t, client, row); stored.PublicKey != php("1") {
		t.Errorf("the record is\n%s\nwant\n%s", stored.PublicKey, php("1"))
	}
}

func TestARecordIsWrittenBackInWebauthnLibsOrderWithoutWhatItDoesntKeep(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	// Keys in another order, base64 of the other kind, an AAGUID in
	// capitals, the old empty trust path, a field webauthn-lib doesn't
	// have, other UI, and no backup eligibility noted yet.
	_, record := storedPasskey(t, client, row)
	reordered := `{"futureField":{"nested":[1]},"otherUI":{"b":"x/y","a":"é"},"uvInitialized":false,"counter":0,` +
		`"userHandle":"` + record["userHandle"].(string) + `","credentialPublicKey":"` + record["credentialPublicKey"].(string) + `",` +
		`"aaguid":"00000000-0000-0000-0000-00000000000A","trustPath":{"type":"Webauthn\\TrustPath\\EmptyTrustPath"},` +
		`"attestationType":"none","transports":["internal"],"type":"public-key","publicKeyCredentialId":"` + key.credentialID() + `="}`
	setPublicKey(t, client, row, reordered)
	b := browser(client, "Browser 1")

	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()

	want := `{"publicKeyCredentialId":"` + key.credentialID() + `","type":"public-key","transports":["internal"],"attestationType":"none",` +
		`"trustPath":[],"aaguid":"00000000-0000-0000-0000-00000000000a","credentialPublicKey":"` + record["credentialPublicKey"].(string) + `",` +
		`"userHandle":"` + record["userHandle"].(string) + `","counter":1,"otherUI":{"b":"x\/y","a":"\u00e9"},` +
		`"backupEligible":false,"backupStatus":false,"uvInitialized":true}`
	if stored, _ := storedPasskey(t, client, row); stored.PublicKey != want {
		t.Errorf("the record is\n%s\nwant\n%s", stored.PublicKey, want)
	}
}

func TestAPasskeyAnswersTheChallengeAfterAPassword(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	options := challengeOptions(t, b, "/login/challenge")
	allowed := options["allowCredentials"].([]any)
	if len(allowed) != 1 || allowed[0].(map[string]any)["id"] != key.credentialID() || options["userVerification"] != "required" {
		t.Fatalf("the challenge's options are %v", options)
	}

	b.PostJSON("/login/challenge/passkey", map[string]any{"credential": key.assert(t, options)}).AssertOK().
		AssertJSONPath("status", "authenticated")
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 2 {
		t.Errorf("the sign in is %+v, want AAL2", rows)
	}
	if meta := *events(t, client)[0].Meta; meta != `{"factors":["password","passkey"]}` {
		t.Errorf("the sign in's meta is %s", meta)
	}
	if stored, _ := storedPasskey(t, client, row); stored.SignCount != 1 {
		t.Errorf("the count is %d", stored.SignCount)
	}
}

func TestAPasskeyConfirmsItsYou(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()

	options := challengeOptions(t, b, "/confirm")
	b.PostJSON("/confirm/passkey", map[string]any{"credential": key.assert(t, options)}).AssertOK()

	assertTypes(t, events(t, client), "signed_in", "confirmed")
	if meta := *events(t, client)[1].Meta; meta != `{"factors":["passkey"]}` {
		t.Errorf("the confirm's meta is %s", meta)
	}
}

func TestAFailedAnswerSpendsTheOptions(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	b := browser(client, "Browser 1")
	issued := loginOptions(t, b)

	key.origin = "https://evil.example"
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, issued)))
	key.origin = "http://localhost"
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, issued)))
	if signedIn(t, b) {
		t.Fatal("options answered twice signed in")
	}

	// At the challenge too: a wrong answer spends the page's options.
	passwordStep(t, b, "taylor@example.test")
	options := challengeOptions(t, b, "/login/challenge")
	key.origin = "https://evil.example"
	b.PostJSON("/login/challenge/passkey", map[string]any{"credential": key.assert(t, options)}).AssertUnprocessable()
	key.origin = "http://localhost"
	b.PostJSON("/login/challenge/passkey", map[string]any{"credential": key.assert(t, options)}).AssertUnprocessable().
		AssertJSONPath("errors.credential.0", "That didn't work. Check it and try again.")

	if stored, _ := storedPasskey(t, client, row); stored.SignCount != 0 || stored.LastUsedAt != nil {
		t.Errorf("a refused answer moved the passkey on: %+v", stored)
	}
}

func TestAnAnswerSentAgainIsRefused(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")
	credential := key.assert(t, loginOptions(t, b))

	signInWithPasskey(b, credential).AssertOK()
	b.PostJSON("/logout", nil).AssertNoContent()

	refusedPasskey(t, signInWithPasskey(b, credential))
}

// A copy of the session made before the answer still holds the options,
// as a cookie session would, so they're spent on the server too, until they
// would have run out anyway.
func TestAChallengeIsSpentOnTheServerUntilItWouldHaveRunOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	ctx := client.Context()
	expiresAt := client.Now().Unix() + 60

	if spent, err := keyring.SpendChallengeForTest(ctx, `{"challenge":"a"}`, expiresAt); err != nil || !spent {
		t.Fatalf("the first answer couldn't spend it: %v", err)
	}
	if spent, _ := keyring.SpendChallengeForTest(ctx, `{"challenge":"a"}`, expiresAt); spent {
		t.Error("a second answer spent it too")
	}
	if spent, _ := keyring.SpendChallengeForTest(ctx, `{"challenge":"b"}`, expiresAt); !spent {
		t.Error("another challenge was spent with it")
	}

	// Remembered for as long as it can be answered, and no longer.
	client.Travel(60 * time.Second)
	if spent, _ := keyring.SpendChallengeForTest(ctx, `{"challenge":"a"}`, expiresAt); spent {
		t.Error("it was forgotten as it ran out")
	}
	client.Travel(time.Second)
	if spent, _ := keyring.SpendChallengeForTest(ctx, `{"challenge":"a"}`, expiresAt); !spent {
		t.Error("it was remembered long after it ran out")
	}
}

func TestACountThatDidntGoUpIsRefusedAndLoggedAsASuspectedClone(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	b := browser(client, "Browser 1")
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()
	b.PostJSON("/logout", nil).AssertNoContent()
	before, _ := storedPasskey(t, client, row)

	// The server has seen 1, and this says 1 again, as a copy would.
	key.counter = 0
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b))))

	logged := events(t, client)
	assertTypes(t, logged, "signed_in", "signed_out", "clone_suspected", "factor_failed")
	if logged[2].Severity != "critical" || *logged[2].Factor != "passkey" || *logged[2].Meta != `{"name":"Passkey"}` || *logged[2].AuthenticatableID != id {
		t.Errorf("the clone is logged as %+v", logged[2])
	}
	if logged[3].Severity != "warning" || *logged[3].Factor != "passkey" || logged[3].AuthenticatableID == nil {
		t.Errorf("the failure is logged as %+v", logged[3])
	}
	if after, _ := storedPasskey(t, client, row); after.PublicKey != before.PublicKey || after.SignCount != before.SignCount ||
		*after.Meta != *before.Meta || *after.LastUsedAt != *before.LastUsedAt {
		t.Errorf("the refused answer changed the passkey: %+v, was %+v", after, before)
	}
}

func TestACloneAtTheChallengeIsLoggedWithTheFailureAfterThePassword(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, func(record *keyring.PasskeyRecord) { record.Counter = 7 })
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	key.counter = 6
	b.PostJSON("/login/challenge/passkey", map[string]any{"credential": key.assert(t, challengeOptions(t, b, "/login/challenge"))}).
		AssertUnprocessable()

	assertTypes(t, events(t, client), "clone_suspected", "factor_failed", "second_factor_failed")
}

func TestOptionsIssuedToAnotherBrowserAreRefused(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	other, b := browser(client, "Browser 1"), browser(client, "Browser 2")
	theirs := loginOptions(t, other)

	// None of its own.
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, theirs)))

	// And with options of its own.
	theirs = loginOptions(t, other)
	loginOptions(t, b)
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, theirs)))
	if signedIn(t, b) {
		t.Error("another browser's options signed in")
	}
}

func TestAnAnswerThatFailsACheckIsRefused(t *testing.T) {
	parallel(t)

	for name, c := range map[string]struct {
		key  func(key *virtualPasskey)
		data func(data map[string]any)
	}{
		"for another origin":            {key: func(k *virtualPasskey) { k.origin = "https://evil.example" }},
		"from inside another page":      {data: func(d map[string]any) { d["crossOrigin"] = true }},
		"under another page":            {data: func(d map[string]any) { d["topOrigin"] = "https://evil.example" }},
		"of a registration's type":      {data: func(d map[string]any) { d["type"] = "webauthn.create" }},
		"for another relying party":     {key: func(k *virtualPasskey) { k.rpID = "evil.example" }},
		"without the user verified":     {key: func(k *virtualPasskey) { k.flags = flagPresent }},
		"without the user present":      {key: func(k *virtualPasskey) { k.flags = flagVerified }},
		"backed up but not eligible":    {key: func(k *virtualPasskey) { k.flags |= flagBackedUp }},
		"now eligible for backup":       {key: func(k *virtualPasskey) { k.flags |= flagEligible }},
		"naming another user's handle":  {key: func(k *virtualPasskey) { k.handle = []byte("someone else") }},
		"signed by another key":         {key: func(k *virtualPasskey) { k.key = newPasskey(t).key }},
		"for another challenge":         {data: func(d map[string]any) { d["challenge"] = webauthn.Encode([]byte("another challenge")) }},
		"from another scheme":           {key: func(k *virtualPasskey) { k.origin = "https://localhost" }},
		"from a subdomain":              {key: func(k *virtualPasskey) { k.origin = "http://www.localhost" }},
		"from the site on another port": {key: func(k *virtualPasskey) { k.origin = "http://localhost:8080" }},
	} {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, quick())
			id := createUser(t, client, "taylor@example.test")
			key := newPasskey(t)
			row := key.add(t, client, id, nil)
			b := browser(client, "Browser 1")
			if c.key != nil {
				c.key(key)
			}

			var change []func(map[string]any)
			if c.data != nil {
				change = append(change, c.data)
			}
			refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b), change...)))
			if signedIn(t, b) {
				t.Error("it signed in")
			}
			if stored, _ := storedPasskey(t, client, row); stored.SignCount != 0 {
				t.Errorf("the count moved to %d", stored.SignCount)
			}
			assertTypes(t, events(t, client), "factor_failed")
		})
	}
}

func TestAnAnswerThatIsntAPublicKeyCredentialIsRefused(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	for name, change := range map[string]func(credential map[string]any){
		"of another type":                  func(c map[string]any) { c["type"] = "password" },
		"whose id isn't its raw ID":        func(c map[string]any) { c["id"] = webauthn.Encode([]byte("another")) },
		"with no response":                 func(c map[string]any) { delete(c, "response") },
		"with an attestation in its stead": func(c map[string]any) { c["response"].(map[string]any)["attestationObject"] = "AA" },
	} {
		t.Run(name, func(t *testing.T) {
			credential := key.assert(t, loginOptions(t, b))
			change(credential)
			refusedPasskey(t, signInWithPasskey(b, credential))
			if signedIn(t, b) {
				t.Error("it signed in")
			}
		})
	}

	// The JSON in a string is read as the JSON itself.
	text, _ := json.Marshal(key.assert(t, loginOptions(t, b)))
	signInWithPasskey(b, string(text)).AssertOK()
}

func TestNoCredentialIsAValidationError(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	b := browser(client, "Browser 1")

	for _, credential := range []any{nil, "", "   ", []any{}, map[string]any{}} {
		signInWithPasskey(b, credential).AssertUnprocessable().
			AssertJSONPath("errors.credential.0", "The credential field is required.")
	}
	b.PostJSON("/login/passkey", map[string]any{}).AssertUnprocessable().
		AssertJSONPath("errors.credential.0", "The credential field is required.")
}

// Only the address's limit bounds a passkey alone, so its failures on an
// account are refusals there, which the log stops writing after
// SecurityLog.Refusals an hour: anyone with a credential's ID could
// otherwise write the account a row a request.
func TestAPasskeyAlonesFailuresAreCappedRefusalsOnTheAccount(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.SecurityLog.Refusals = 3 }))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	key.origin = "https://evil.example"
	b := browser(client, "Browser 1")

	for range 5 {
		refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b))))
	}

	logged := events(t, client)
	assertTypes(t, logged, "factor_failed", "factor_failed", "factor_failed", "refusals_limited")
	for _, row := range logged {
		if row.AuthenticatableID == nil || *row.AuthenticatableID != id {
			t.Errorf("an entry isn't on the account: %+v", row)
		}
	}

	// A wrong answer at the challenge, after the password, is no refusal:
	// every one is written.
	passwordStep(t, b, "taylor@example.test")
	for range 4 {
		b.PostJSON("/login/challenge/passkey", map[string]any{"credential": key.assert(t, challengeOptions(t, b, "/login/challenge"))}).AssertUnprocessable()
	}
	if got := len(events(t, client)); got != 4+8 {
		t.Errorf("the log has %d entries, want 12", got)
	}
}

// Limits.PerIP refuses a passkey alone as the PHP package's
// EnsureNotThrottled does, before VerifyFactor: nothing is looked at, so
// the options the browser holds are neither taken from its session nor
// spent, and they still answer once the address may try again.
func TestThePerIPLimitRefusesAPasskeyAloneBeforeItsOptionsAreTaken(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Limits.PerIP = 1 }))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	b := browser(client, "Browser 1")
	key.origin = "https://evil.example"
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b))))
	key.origin = "http://localhost"

	options := loginOptions(t, b)
	signInWithPasskey(b, key.assert(t, options)).AssertStatus(429).
		AssertExactJSON(map[string]any{
			"reason":  "throttled",
			"message": "Too many login attempts. Please try again in 60 seconds.",
			"errors":  map[string]any{"credential": []any{"Too many login attempts. Please try again in 60 seconds."}},
		})

	if signedIn(t, b) {
		t.Fatal("it signed in past the limit")
	}
	logged := events(t, client)
	assertTypes(t, logged, "factor_failed", "locked_out")
	if lockout := logged[1]; *lockout.Factor != "passkey" || lockout.AuthenticatableID != nil {
		t.Errorf("the lockout is logged as %+v", lockout)
	}
	if stored, _ := storedPasskey(t, client, row); stored.SignCount != 0 || stored.LastUsedAt != nil {
		t.Errorf("the refused answer moved the passkey on: %+v", stored)
	}

	client.Travel(61 * time.Second)
	signInWithPasskey(b, key.assert(t, options)).AssertOK().AssertJSONPath("status", "authenticated")
}

// A policy asking more than the passkey proved goes on to the challenge,
// as after a password: on a new session ID, with the attempt saved, and
// remember me and trust asked for with the passkey kept for the end.
func TestAPolicyAskingMoreThanAPasskeyProvesGoesOnToTheChallenge(t *testing.T) {
	parallel(t)

	// A password and a passkey, which a passkey alone doesn't meet.
	client := newApp(t, quick(withDevices).Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement {
		return keyring.AAL2.Requirement().Including(keyring.Knowledge)
	}))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	b := browser(client, "Browser 1")
	options := loginOptions(t, b)
	before := copyOf(t, client, b.GetJSON("/login").AssertOK().Cookie(sessionCookie(client)), "Browser 1")

	b.PostJSON("/login/passkey", map[string]any{"credential": key.assert(t, options), "remember": true, "trust": true}).
		AssertStatus(202).
		AssertJSONPath("status", "challenge").
		AssertJSONPath("page", "challenge")

	if signedIn(t, b) {
		t.Fatal("a passkey alone met a policy asking for something known")
	}
	// The passkey counted, and the attempt waits on the challenge with it.
	if stored, _ := storedPasskey(t, client, row); stored.SignCount != 1 {
		t.Errorf("the passkey's count is %d", stored.SignCount)
	}
	assertTypes(t, events(t, client))

	// The session from before the passkey has no part in it: it moved to
	// a new ID, so an answer on the old one is refused unread.
	before.GetJSON("/login/challenge").AssertUnprocessable().AssertJSONPath("page", "login")
	assertCSRFMismatch(before.PostJSON("/login/challenge/password", map[string]any{"password": password}))

	// The attempt was saved with the passkey on it, and what was asked for
	// with it: the password finishes it, remembered and trusted.
	b.GetJSON("/login/challenge").AssertOK().AssertJSONPath("props.factor", "password")
	b.PostJSON("/login/challenge/password", map[string]any{"password": password}).AssertOK().AssertJSONPath("status", "authenticated")
	if meta := *loggedOf(t, client, "signed_in")[0].Meta; meta != `{"factors":["passkey","password"]}` {
		t.Errorf("the sign in's meta is %s", meta)
	}
	if rows := sessionRows(t, client); len(rows) != 1 || !rows[0].Remembered {
		t.Errorf("the records are %+v, want one remembered", rows)
	}
	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 1")]; until == nil {
		t.Error("the device isn't trusted")
	}
}

// Remember me and trust posted with a passkey alone are kept, and a
// verified passkey is two factors, so it earns the trust a password alone
// never does.
func TestRememberMeAndTrustComeWithAPasskeyAlone(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	res := b.PostJSON("/login/passkey", map[string]any{"credential": key.assert(t, loginOptions(t, b)), "remember": true, "trust": true}).
		AssertOK().AssertJSONPath("status", "authenticated")

	rows := sessionRows(t, client)
	if len(rows) != 1 || !rows[0].Remembered {
		t.Fatalf("the records are %+v, want one remembered", rows)
	}
	if set := res.Cookie(rememberedSession); set == nil || set.Value != rows[0].ID || res.Cookie("remember_web") == nil {
		t.Errorf("the remember cookies are %+v, %+v", set, res.Cookie("remember_web"))
	}
	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 1")]; until == nil || !until.Equal(trustedFrom(client)) {
		t.Errorf("the device is trusted until %v, want %v", until, trustedFrom(client))
	}

	// Without them, neither.
	other := browser(client, "Browser 2")
	res = signInWithPasskey(other, key.assert(t, loginOptions(t, other))).AssertOK()
	if res.Cookie(rememberedSession) != nil || res.Cookie("remember_web") != nil {
		t.Error("a passkey without remember me set a remember cookie")
	}
	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 2")]; until != nil {
		t.Errorf("the second device is trusted until %v, though nobody asked", until)
	}
}

// A passkey whose user is gone is nobody's: refused as a key nobody added,
// with the failure on no account, and the passkey left as it was.
func TestAPasskeyWhoseUserIsGoneIsNobodys(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	if _, err := db.Table("users").Where("id", "=", id).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")

	refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b))))

	if signedIn(t, b) {
		t.Error("it signed in")
	}
	logged := events(t, client)
	assertTypes(t, logged, "factor_failed")
	if logged[0].AuthenticatableID != nil {
		t.Errorf("the failure is logged as %+v", logged[0])
	}
	if stored, _ := storedPasskey(t, client, row); stored.SignCount != 0 || stored.LastUsedAt != nil {
		t.Errorf("the passkey moved on: %+v", stored)
	}
}

func TestAKeyNobodyAddedIsRefusedAsNobodys(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	b := browser(client, "Browser 1")

	refusedPasskey(t, signInWithPasskey(b, newPasskey(t).assert(t, loginOptions(t, b))))

	logged := events(t, client)
	assertTypes(t, logged, "factor_failed")
	if logged[0].AuthenticatableID != nil {
		t.Errorf("the failure names %d", *logged[0].AuthenticatableID)
	}
}

func TestAPasskeyOfAnotherKindOfAccountIsNobodys(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	if _, err := db.Table("keyring_authenticators").Where("id", "=", row).Update(client.Context(), db.Values{"authenticatable_type": `App\Models\Admin`}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")

	refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b))))
	if logged := events(t, client); len(logged) != 1 || logged[0].AuthenticatableID != nil {
		t.Errorf("the failure is %+v", logged)
	}
}

func TestOptionsThatRanOutAreRefused(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	options := loginOptions(t, b)
	client.Travel(5*time.Minute + time.Second)
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, options)))

	// Just inside, they still work.
	options = loginOptions(t, b)
	client.Travel(5 * time.Minute)
	signInWithPasskey(b, key.assert(t, options)).AssertOK()
}

func TestLoginOptionsLastAsLongAsTheBrowserWaitsAtLeast(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.WebAuthn.LoginOptionsFor = time.Second
		cfg.WebAuthn.Timeout = 90*time.Second + time.Millisecond
	}))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	options := loginOptions(t, b)
	if options["timeout"] != 90001.0 {
		t.Errorf("the timeout is %v", options["timeout"])
	}
	client.Travel(91 * time.Second)
	signInWithPasskey(b, key.assert(t, options)).AssertOK()
}

func TestAskingForLoginOptionsTooOftenIsA429(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Limits.LoginOptions = 2 }))
	client.FreezeSecond()
	b := browser(client, "Browser 1")

	loginOptions(t, b)
	loginOptions(t, b)
	b.GetJSON("/login/passkey/options").AssertStatus(429).AssertHeader("X-Ratelimit-Limit", "2")
	assertTypes(t, events(t, client), "rate_limited")

	// Signing in isn't counted against it.
	b.PostJSON("/login/passkey", map[string]any{"credential": "x"}).AssertUnprocessable()
}

func TestASignedInBrowserIsSentToTheSitesRoot(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")
	options := loginOptions(t, b)
	signInWithPasskey(b, key.assert(t, options)).AssertOK()

	b.WithHeader("Accept", "text/html").Get("/login/passkey/options").AssertRedirect(site(""))
}

func TestASyncedPasskeySignsInWithItsCountAtZero(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.flags |= flagEligible | flagBackedUp
	key.countStaysZero = true
	row := key.add(t, client, id, func(record *keyring.PasskeyRecord) { record.BackupEligible, record.BackedUp = true, true })
	b := browser(client, "Browser 1")

	// Twice: a count that stays 0 is no sign of a copy.
	for range 2 {
		signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()
		b.PostJSON("/logout", nil).AssertNoContent()
	}

	stored, record := storedPasskey(t, client, row)
	if stored.SignCount != 0 || record["backupEligible"] != true || record["backupStatus"] != true {
		t.Errorf("the passkey is %+v, %v", stored, record)
	}
	// A synced passkey can leave its device.
	if rows := sessionRows(t, client); rows[0].Assurance != 2 {
		t.Errorf("it signed in at %d", rows[0].Assurance)
	}

	// It can lose its backup, and the record and meta follow.
	key.flags &^= flagBackedUp
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()
	stored, record = storedPasskey(t, client, row)
	if record["backupStatus"] != false || !sameJSON(client.Context(), text(stored.Meta), `{"user_verified":true,"backup_eligible":true,"backed_up":false}`) {
		t.Errorf("the passkey is %+v, %v", stored, record)
	}
}

func TestARecordThatNeverNotedBackupEligibilityTakesTheAnswers(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.flags |= flagEligible
	row := key.add(t, client, id, nil)
	editRecord(t, client, row, func(record map[string]any) { record["backupEligible"] = nil })
	b := browser(client, "Browser 1")

	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()
	if _, record := storedPasskey(t, client, row); record["backupEligible"] != true {
		t.Errorf("the record notes %v", record["backupEligible"])
	}

	// And it's fixed from then on.
	b.PostJSON("/logout", nil).AssertNoContent()
	key.flags &^= flagEligible
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b))))
}

func TestAKeyThatVerifiedTheUserForTheFirstTimeIsNoted(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.WebAuthn.RequireUserVerification = false }))
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, func(record *keyring.PasskeyRecord) { record.UserVerified = false })
	b := browser(client, "Browser 1")

	// Not yet verified, which the challenge takes as one factor.
	key.flags = flagPresent
	passwordStep(t, b, "taylor@example.test")
	options := challengeOptions(t, b, "/login/challenge")
	if options["userVerification"] != "preferred" {
		t.Errorf("the challenge asks for %v", options["userVerification"])
	}
	b.PostJSON("/login/challenge/passkey", map[string]any{"credential": key.assert(t, options)}).AssertOK()
	if _, record := storedPasskey(t, client, row); record["uvInitialized"] != false {
		t.Errorf("uvInitialized is %v", record["uvInitialized"])
	}
	b.PostJSON("/logout", nil).AssertNoContent()

	key.flags = flagPresent | flagVerified
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()
	if _, record := storedPasskey(t, client, row); record["uvInitialized"] != true {
		t.Errorf("uvInitialized is %v", record["uvInitialized"])
	}
}

func TestAPasskeyThatDidntVerifyTheUserIsOneFactorWhereItNeedNot(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.WebAuthn.RequireUserVerification = false }))
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, func(record *keyring.PasskeyRecord) { record.UserVerified = false })
	key.flags = flagPresent
	b := browser(client, "Browser 1")

	// Alone, the options still ask for it.
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b))))

	// After the password, it's the second factor.
	passwordStep(t, b, "taylor@example.test")
	b.PostJSON("/login/challenge/passkey", map[string]any{"credential": key.assert(t, challengeOptions(t, b, "/login/challenge"))}).AssertOK()
	if rows := sessionRows(t, client); rows[0].Assurance != 2 {
		t.Errorf("it signed in at %d", rows[0].Assurance)
	}
}

func TestARecordThatCantBeReadIsRefused(t *testing.T) {
	parallel(t)

	ed448 := webauthn.Encode(slices.Concat([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x07, 0x21, 0x58, 0x20}, make([]byte, 32)))

	for name, change := range map[string]func(record map[string]any){
		"an Ed448 key":             func(r map[string]any) { r["credentialPublicKey"] = ed448 },
		"not a key":                func(r map[string]any) { r["credentialPublicKey"] = "not a key" },
		"no key":                   func(r map[string]any) { delete(r, "credentialPublicKey") },
		"no counter":               func(r map[string]any) { delete(r, "counter") },
		"a counter that's text":    func(r map[string]any) { r["counter"] = "0" },
		"a counter with a decimal": func(r map[string]any) { r["counter"] = 0.5 },
		"no user handle":           func(r map[string]any) { delete(r, "userHandle") },
		"no transports":            func(r map[string]any) { delete(r, "transports") },
		"no aaguid":                func(r map[string]any) { r["aaguid"] = "not a uuid" },
		"an unknown trust path":    func(r map[string]any) { r["trustPath"] = map[string]any{"type": "other"} },
		"a flag that's text":       func(r map[string]any) { r["backupStatus"] = "false" },
	} {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, quick())
			id := createUser(t, client, "taylor@example.test")
			key := newPasskey(t)
			row := key.add(t, client, id, nil)
			editRecord(t, client, row, change)
			b := browser(client, "Browser 1")

			refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b))))
			if stored, _ := storedPasskey(t, client, row); stored.SignCount != 0 {
				t.Errorf("the count moved to %d", stored.SignCount)
			}
		})
	}

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	setPublicKey(t, client, row, "not json")
	b := browser(client, "Browser 1")
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b))))
}

// ed25519Passkey is a passkey whose record holds an Ed25519 key, and the
// key's private half, which its answers have to be signed again with.
func ed25519Passkey(t *testing.T, client *laraveltest.Client) (*virtualPasskey, ed25519.PrivateKey) {
	t.Helper()

	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, nil)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	editRecord(t, client, row, func(record map[string]any) {
		record["credentialPublicKey"] = webauthn.Encode(slices.Concat([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20}, public))
	})

	return key, private
}

func TestAnEd25519PasskeySignsIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	key, private := ed25519Passkey(t, client)
	b := browser(client, "Browser 1")
	credential := key.assert(t, loginOptions(t, b))
	resignEd25519(t, credential, private)

	signInWithPasskey(b, credential).AssertOK()
}

func TestAnEd25519PasskeyIsRefusedOnceTheApplicationStopsTakingEdDSA(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = []string{"ES256"} }))
	key, private := ed25519Passkey(t, client)
	b := browser(client, "Browser 1")
	credential := key.assert(t, loginOptions(t, b))
	resignEd25519(t, credential, private)

	refusedPasskey(t, signInWithPasskey(b, credential))
}

func TestAnotherUsersPasskeyCantAnswerTheChallenge(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	taylor := createUser(t, client, "taylor@example.test")
	mine := newPasskey(t)
	mine.add(t, client, taylor, nil)
	someone := createUser(t, client, "someone@example.test")
	theirs := newPasskey(t)
	theirs.add(t, client, someone, nil)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	options := challengeOptions(t, b, "/login/challenge")
	b.PostJSON("/login/challenge/passkey", map[string]any{"credential": theirs.assert(t, options)}).AssertUnprocessable()
	if signedIn(t, b) {
		t.Error("someone else's passkey answered the challenge")
	}
}

func TestAnyOfTheUsersPasskeysAnswersTheChallenge(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	first, second := newPasskey(t), newPasskey(t)
	first.add(t, client, id, nil)
	row := second.add(t, client, id, nil)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	options := challengeOptions(t, b, "/login/challenge")
	if allowed := options["allowCredentials"].([]any); len(allowed) != 2 {
		t.Fatalf("the challenge allows %v", allowed)
	}
	b.PostJSON("/login/challenge/passkey", map[string]any{"credential": second.assert(t, options)}).AssertOK()
	if stored, _ := storedPasskey(t, client, row); stored.SignCount != 1 {
		t.Errorf("the second passkey's count is %d", stored.SignCount)
	}
}

func TestOptionsFromASignInAloneDontAnswerTheChallengeNorTheOtherWay(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	alone := loginOptions(t, b)
	passwordStep(t, b, "taylor@example.test")
	b.PostJSON("/login/challenge/passkey", map[string]any{"credential": key.assert(t, alone)}).AssertUnprocessable()

	options := challengeOptions(t, b, "/login/challenge")
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, options)))
}

// Both requests reach the row while the first holds it inside its
// transaction, both with an answer that's right against the count it had:
// only the check on the locked row stops the second.
func TestTwoAnswersAtOnceAgainstOneStoredCountPassOnce(t *testing.T) {
	client, php := sharedApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	first, second := browser(client, "Browser 1"), browser(client, "Browser 2")
	firstAnswer := key.assert(t, loginOptions(t, first))
	key.counter = 0
	secondAnswer := key.assert(t, loginOptions(t, second))

	holding, release := make(chan struct{}), make(chan struct{})
	var held bool
	keyring.OnSpendingForTest(t.Cleanup, func(context.Context) {
		if !held {
			held = true
			close(holding)
			<-release
		}
	})

	firstDone, secondDone := make(chan *webtest.Response, 1), make(chan *webtest.Response, 1)
	go func() { firstDone <- signInWithPasskey(first, firstAnswer) }()
	select {
	case <-holding:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("the first answer never reached its transaction")
	}
	go func() { secondDone <- signInWithPasskey(second, secondAnswer) }()
	waited := php.waitingOnALock(false, nil)
	close(release)

	(<-firstDone).AssertOK()
	refusedPasskey(t, <-secondDone)
	if !waited {
		t.Error("the second answer didn't wait for the first's row")
	}
}

func TestWithPasskeysOffTheirRoutesAre404sAndAUserWithOneCantSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Factors.Passkeys = false }))
	id := createUser(t, client, "taylor@example.test")
	newPasskey(t).add(t, client, id, nil)
	b := browser(client, "Browser 1")

	b.GetJSON("/login/passkey/options").AssertNotFound()
	b.PostJSON("/login/passkey", map[string]any{"credential": "x"}).AssertNotFound()
	signIn(b, "taylor@example.test", password).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "Your account needs a sign-in method that isn't set up. Please contact support.")
}

func TestThePasskeyIsOfferedFirstOnTheChallenge(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id, _ := userWithApp(t, client, "taylor@example.test")
	newPasskey(t).add(t, client, id, nil)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	b.GetJSON("/login/challenge").AssertOK().
		AssertJSONPath("props.factor", "passkey").
		AssertJSONPath("props.alternatives.0.factor", "totp")
	b.GetJSON("/login/challenge/totp").AssertOK().AssertJSONPath("props.challenge", []any{})
}

func TestAUserHandleIsTheOldestKeysOrAKeyedHashOfTheAccount(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	k := keyring.From[user](client.Context())

	handle, err := k.UserHandle(client.Context(), &user{ID: 42})
	if err != nil {
		t.Fatal(err)
	}
	encrypter, err := crypt.From(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if want := keyring.KeyedHashForTest(encrypter.Keys()[0], "webauthn-user-handles", `App\Models\User:42`); string(handle) != want {
		t.Errorf("the handle is %s, want %s", handle, want)
	}

	// Once the account has a key, its handle is the key's.
	id := createUser(t, client, "taylor@example.test")
	addAuthenticator(t, client, id, db.Values{
		"factor": "passkey", "name": "Old", "credential_id": "old", "created_at": client.Now().UTC().Truncate(time.Second).AddDate(0, 0, -1),
		"public_key": `{"publicKeyCredentialId":"AQID","type":"public-key","transports":[],"attestationType":"none","trustPath":[],"aaguid":"00000000-0000-0000-0000-000000000000","credentialPublicKey":"AQID","userHandle":"aGFuZGxl","counter":0}`,
	})
	if handle, err := k.UserHandle(client.Context(), &user{ID: id}); err != nil || string(handle) != "handle" {
		t.Errorf("the handle is %q, %v", handle, err)
	}
}

func TestOriginsAndAnIDThatCantMatchStopTheApplicationBooting(t *testing.T) {
	parallel(t)

	for name, c := range map[string]struct {
		configure func(cfg *keyring.Config)
		env       map[string]string
	}{
		"an origin that isn't a URL": {configure: func(cfg *keyring.Config) { cfg.WebAuthn.Origins = []string{"example.com"} }},
		"an ID that isn't the host":  {configure: func(cfg *keyring.Config) { cfg.WebAuthn.RelyingPartyID = "other.example" }},
		"an ID under the host":       {configure: func(cfg *keyring.Config) { cfg.WebAuthn.RelyingPartyID = "www.example.com" }},
		"an origin the ID isn't over": {configure: func(cfg *keyring.Config) {
			cfg.WebAuthn.Origins = []string{"https://example.com", "https://evil.example"}
		}},
		"an APP_URL that isn't a URL": {env: map[string]string{"APP_URL": "example.com"}},
		"an unknown algorithm":        {configure: func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = []string{"ES384"} }},
		"no algorithm":                {configure: func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = nil }},
		"ML-DSA misspelled":           {configure: func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = []string{"ES256", "MLDSA65"} }},
		"a host ending like the ID": {configure: func(cfg *keyring.Config) {
			cfg.WebAuthn.RelyingPartyID, cfg.WebAuthn.Origins = "example.com", []string{"https://notexample.com"}
		}},
		"a negative timeout for a page": {configure: func(cfg *keyring.Config) { cfg.WebAuthn.Timeout = -time.Second }},
		"a host with no ASCII form": {configure: func(cfg *keyring.Config) {
			cfg.WebAuthn.RelyingPartyID, cfg.WebAuthn.Origins = "xn--zz.example", []string{"https://xn--zz.example"}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			k := quick()
			if c.configure != nil {
				k = quick(c.configure)
			}
			if err := bootError(t, k, c.env); err == nil {
				t.Error("it booted")
			}
		})
	}
}

func TestAnUnknownAlgorithmIsRefusedNamingEveryOneKeyringKnows(t *testing.T) {
	parallel(t)

	err := bootError(t, quick(func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = []string{"ML-DSA-128"} }), nil)
	if err == nil || !strings.Contains(err.Error(), `WebAuthn.Algorithms has "ML-DSA-128", but Keyring only knows the WebAuthn algorithms ES256, EdDSA, RS256, ML-DSA-44, ML-DSA-65 and ML-DSA-87`) {
		t.Errorf("booting said %v", err)
	}
	if err := bootError(t, quick(func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} }), nil); err != nil {
		t.Errorf("ML-DSA alone didn't boot: %v", err)
	}
}

func TestMLDSAAloneStopsBootingWhereThisBuildHasNoMLDSA(t *testing.T) {
	keyring.WithoutMLDSAForTest(t.Cleanup)

	err := bootError(t, quick(func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} }), nil)
	if err == nil || !strings.Contains(err.Error(), "WebAuthn.Algorithms lists only ML-DSA, which this build can't check: the FIPS 140-3 Go Cryptographic Module v1.0.0 doesn't have it") {
		t.Errorf("booting said %v", err)
	}
	if err := bootError(t, quick(func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = []string{"ML-DSA-65", "ES256"} }), nil); err != nil {
		t.Errorf("ML-DSA with ES256 didn't boot: %v", err)
	}
	// An unknown name is refused for itself, not as ML-DSA.
	if err := bootError(t, quick(func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = []string{"ES384"} }), nil); err == nil || strings.Contains(err.Error(), "lists only ML-DSA") {
		t.Errorf("booting said %v", err)
	}
}

func TestOriginsABrowserCouldAnswerFromBoot(t *testing.T) {
	parallel(t)

	for name, configure := range map[string]func(cfg *keyring.Config){
		"APP_URL's": nil,
		"a subdomain under the ID": func(cfg *keyring.Config) {
			cfg.WebAuthn.RelyingPartyID, cfg.WebAuthn.Origins = "example.com", []string{"https://app.example.com", "http://example.com"}
		},
		"another ID with its own origin": func(cfg *keyring.Config) {
			cfg.WebAuthn.RelyingPartyID, cfg.WebAuthn.Origins = "example.org", []string{"https://login.example.org:8443"}
		},
		"anything, with passkeys off": func(cfg *keyring.Config) { cfg.Factors.Passkeys, cfg.WebAuthn.Origins = false, []string{"nonsense"} },
		// A browser sends the ASCII form, which the origin is taken in.
		"a Unicode origin under its ASCII ID": func(cfg *keyring.Config) {
			cfg.WebAuthn.RelyingPartyID, cfg.WebAuthn.Origins = "xn--bcher-kva.example", []string{"https://bücher.example"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			k := quick()
			if configure != nil {
				k = quick(configure)
			}
			if err := bootError(t, k, nil); err != nil {
				t.Error(err)
			}
		})
	}
}

// bootError is the error Keyring stops an application starting with, with
// APP_URL and the like from env, or nil when it starts.
func bootError(t testing.TB, k *keyring.Keyring[user], env map[string]string) error {
	t.Helper()

	options := laravel.Options{Packages: []laravel.Package{k}}
	if env != nil {
		options.Env = config.NewEnv(env)
	}
	if _, err := laravel.New(options); err != nil && strings.Contains(err.Error(), "keyring:") {
		return err
	}

	return nil
}

// resignEd25519 signs the answer again with an Ed25519 key, as a key of
// that kind would have signed it.
func resignEd25519(t testing.TB, credential map[string]any, private ed25519.PrivateKey) {
	t.Helper()

	response := credential["response"].(map[string]any)
	authData, _ := webauthn.DecodeNoPadding(response["authenticatorData"].(string))
	clientData, _ := webauthn.DecodeNoPadding(response["clientDataJSON"].(string))
	hash := sha256.Sum256(clientData)
	response["signature"] = webauthn.Encode(ed25519.Sign(private, slices.Concat(authData, hash[:])))
}
