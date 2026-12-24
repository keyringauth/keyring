package keyring_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/schema"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/webauthn"
)

// keyring:import, as the Rust crate's tests/it/console.rs and
// tests/it/import_passkeys.rs have it: Fortify's two-factor columns and
// laravel/passkeys' passkeys come across as the PHP package imports them,
// and sign in.

// fortifyApp is the tests' application with Fortify's columns on the users
// table, and laravel/passkeys' passkeys table, made inside the test's
// transaction, so on PostgreSQL they go when it rolls back.
func fortifyApp(t testing.TB, k *keyring.Keyring[user]) *laraveltest.Client {
	t.Helper()

	client := newApp(t, k, withDDL)
	ctx := client.Context()
	err := schema.Alter(ctx, "users", func(table *schema.Blueprint) {
		table.Text("two_factor_secret").Nullable()
		table.Text("two_factor_recovery_codes").Nullable()
		table.Timestamp("two_factor_confirmed_at").Precision(0).Nullable()
	})
	if err == nil {
		err = schema.Create(ctx, "passkeys", func(table *schema.Blueprint) {
			table.ID()
			table.BigInteger("user_id")
			table.Text("name")
			table.String("credential_id")
			table.JSON("credential")
			table.Timestamp("last_used_at").Precision(0).Nullable()
			table.Timestamp("created_at").Precision(0).Nullable()
			table.Timestamp("updated_at").Precision(0).Nullable()
		})
	}
	if err != nil {
		t.Fatal(err)
	}

	return client
}

// fortified is what Fortify writes: the value serialized as PHP does, then
// encrypted with the application key.
func fortified(t testing.TB, client *laraveltest.Client, value string) string {
	t.Helper()

	encrypted, err := crypt.EncryptString(client.Context(), fmt.Sprintf(`s:%d:"%s";`, len(value), value))
	if err != nil {
		t.Fatal(err)
	}

	return encrypted
}

var fortifyCodes = []string{"abcdefghij-KLMNOPQRST", "ABCDEFGHIJ-klmnopqrst"}

// fortifyUser gives a new user Fortify's authenticator app, confirmed when
// asked, with its recovery codes when there are some.
func fortifyUser(t testing.TB, client *laraveltest.Client, email string, confirmed bool, codes []string) int64 {
	t.Helper()

	id := createUser(t, client, email)
	values := db.Values{"two_factor_secret": fortified(t, client, appSecret)}
	if confirmed {
		values["two_factor_confirmed_at"] = time.Unix(1_700_000_000, 0).UTC()
	}
	if codes != nil {
		listed, _ := json.Marshal(codes)
		values["two_factor_recovery_codes"] = fortified(t, client, string(listed))
	}
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), values); err != nil {
		t.Fatal(err)
	}

	return id
}

type importedRow struct {
	Factor      string     `db:"factor"`
	Meta        *string    `db:"meta"`
	IsDefault   bool       `db:"is_default"`
	CreatedAt   *time.Time `db:"created_at"`
	ConfirmedAt *time.Time `db:"confirmed_at"`
	LastUsedAt  *time.Time `db:"last_used_at"`
	PublicKey   *string    `db:"public_key"`
	Name        *string    `db:"name"`
	Transports  *string    `db:"transports"`
}

func importedFactors(t testing.TB, client *laraveltest.Client, id int64) []importedRow {
	t.Helper()

	rows, err := db.Table("keyring_authenticators").
		Select("factor", "meta", "is_default", "created_at", "confirmed_at", "last_used_at", "public_key", "name", "transports").
		Where("authenticatable_id", "=", id).OrderBy("factor").OrderBy("created_at").Get[importedRow](client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return rows
}

func importedMeta(t testing.TB, row importedRow) map[string]any {
	t.Helper()

	var meta map[string]any
	if row.Meta == nil || json.Unmarshal([]byte(*row.Meta), &meta) != nil {
		t.Fatalf("the row's meta is %v", row.Meta)
	}

	return meta
}

// countOf is the count a summary line gives, or -1.
func countOf(output, label string) int {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, label+" .") {
			var count int
			if _, err := fmt.Sscan(line[strings.LastIndex(line, " ")+1:], &count); err == nil {
				return count
			}
		}
	}

	return -1
}

func TestFortifysTwoFactorColumnsComeAcrossAndSignIn(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	client.FreezeSecond()
	id := fortifyUser(t, client, consoleEmail, true, fortifyCodes)

	ran := client.Command("keyring:import fortify").AssertSuccessful()
	if countOf(ran.Stdout, "Authenticator apps") != 1 || countOf(ran.Stdout, "Recovery code sets") != 1 {
		t.Fatalf("the import said %q", ran.Stdout)
	}

	imported := importedFactors(t, client, id)
	if len(imported) != 2 || imported[0].Factor != "recovery" || imported[1].Factor != "totp" {
		t.Fatalf("the import stored %+v", imported)
	}
	if meta := importedMeta(t, imported[1]); meta["imported_from"] != "fortify" || !imported[1].IsDefault {
		t.Errorf("the app's meta is %v and default %t", meta, imported[1].IsDefault)
	}
	// Added when Fortify confirmed it, so it's established from the start.
	if confirmed := time.Unix(1_700_000_000, 0); imported[1].CreatedAt == nil || !imported[1].CreatedAt.Equal(confirmed) || !imported[0].CreatedAt.Equal(confirmed) {
		t.Errorf("the factors were added %v and %v, want when Fortify confirmed them", imported[1].CreatedAt, imported[0].CreatedAt)
	}

	// The authenticator app is asked for, and its codes work.
	b := browser(client, "Browser 1")
	passwordStep(t, b, consoleEmail)
	answer(b, "totp", code(client, 0)).AssertOK()

	// So do Fortify's recovery codes, as Fortify showed them.
	other := browser(client, "Browser 2")
	passwordStep(t, other, consoleEmail)
	answer(other, "recovery", fortifyCodes[0]).AssertOK()

	// Run again, nothing more comes across.
	again := client.Command("keyring:import fortify").AssertSuccessful()
	if countOf(again.Stdout, "Already imported") != 1 {
		t.Errorf("the second run said %q", again.Stdout)
	}
	if rows := importedFactors(t, client, id); len(rows) != 2 {
		t.Errorf("the second run left %d factors", len(rows))
	}
}

func TestADryRunWritesNothing(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := fortifyUser(t, client, consoleEmail, true, nil)

	client.Command("keyring:import fortify --dry-run").AssertSuccessful().
		AssertErrorOutputContains("Dry run: nothing was written.")

	if rows := importedFactors(t, client, id); len(rows) != 0 {
		t.Errorf("a dry run stored %+v", rows)
	}
}

func TestASecretNeverConfirmedNeedsFortifysConfirmOption(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := fortifyUser(t, client, consoleEmail, false, nil)

	client.Command("keyring:import fortify").AssertExitCode(1).
		AssertErrorOutputContains(fmt.Sprintf("Failed user %d: its secret was never confirmed and Fortify's confirm option can't be read.", id))

	client.Command("keyring:import fortify --fortify-confirm=on").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("Skipped user %d: its secret was never confirmed, so Fortify wasn't enforcing it.", id))
	if rows := importedFactors(t, client, id); len(rows) != 0 {
		t.Fatalf("a secret Fortify wasn't enforcing came across: %+v", rows)
	}

	client.Command("keyring:import fortify --fortify-confirm=sometimes").AssertExitCode(1).
		AssertErrorOutputContains(`--fortify-confirm must be "on" or "off".`)

	client.Command("keyring:import fortify --fortify-confirm=off").AssertSuccessful()
	if rows := importedFactors(t, client, id); len(rows) != 1 {
		t.Errorf("with confirm off the import stored %+v", rows)
	}
}

func TestASecretThatCantBeReadKeepsTheUserChallenged(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := fortifyUser(t, client, consoleEmail, true, nil)
	unreadable, err := crypt.EncryptString(client.Context(), appSecret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"two_factor_secret": unreadable}); err != nil {
		t.Fatal(err)
	}

	client.Command("keyring:import fortify").AssertExitCode(1).
		AssertErrorOutputContains(fmt.Sprintf("Failed user %d: its two factor secret or recovery codes can't be decrypted", id)).
		AssertErrorOutputContains("Some factors could not be imported. Sort them out before removing Fortify.")

	standIn := importedFactors(t, client, id)
	if len(standIn) != 1 || importedMeta(t, standIn[0])["import_failed_from"] != "fortify" {
		t.Fatalf("the failed import left %+v", standIn)
	}

	// Still asked for a second factor, rather than let in on the password.
	passwordStep(t, browser(client, "Browser 1"), consoleEmail)

	// Once it can be read, the stand-in is replaced.
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"two_factor_secret": fortified(t, client, appSecret)}); err != nil {
		t.Fatal(err)
	}
	client.Command("keyring:import fortify").AssertSuccessful()
	if rows := importedFactors(t, client, id); len(rows) != 1 || importedMeta(t, rows[0])["imported_from"] != "fortify" {
		t.Errorf("the second run left %+v", rows)
	}
}

func TestAUserWithSignInMethodsAlreadyKeepsThem(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := fortifyUser(t, client, consoleEmail, true, nil)
	addApp(t, client, id, otherSecret, "sha1")

	client.Command("keyring:import fortify").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("Skipped user %d: they already have sign-in methods in Keyring, so Fortify's are left out", id))
	if rows := importedFactors(t, client, id); len(rows) != 1 {
		t.Errorf("the import stored %+v alongside the user's own", rows)
	}
}

func TestRecoveryCodesTooShortToKeepStayBehind(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := fortifyUser(t, client, consoleEmail, true, []string{"12345678"})

	client.Command("keyring:import fortify").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("Skipped the recovery codes of user %d", id))
	if rows := importedFactors(t, client, id); len(rows) != 1 || rows[0].Factor != "totp" {
		t.Errorf("the import stored %+v", rows)
	}
}

// Recovery codes that aren't a list of strings fail the user, as in the
// PHP package and the Rust crate, rather than come across as no codes.
func TestRecoveryCodesThatArentAListFailTheUser(t *testing.T) {
	parallel(t)

	for _, codes := range []string{"null", `{"a":"abcdefghij-KLMNOPQRST"}`, `"abcdefghij-KLMNOPQRST"`, `[1]`, "not json"} {
		t.Run(codes, func(t *testing.T) {
			client := fortifyApp(t, quick())
			id := fortifyUser(t, client, consoleEmail, true, nil)
			if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"two_factor_recovery_codes": fortified(t, client, codes)}); err != nil {
				t.Fatal(err)
			}

			client.Command("keyring:import fortify").AssertExitCode(1).
				AssertErrorOutputContains(fmt.Sprintf("Failed user %d: its two factor secret or recovery codes are in an unexpected format", id))
			if rows := importedFactors(t, client, id); len(rows) != 1 || importedMeta(t, rows[0])["import_failed_from"] != "fortify" {
				t.Errorf("the failed import left %+v, want its stand-in", rows)
			}
		})
	}
}

// A users table without two_factor_confirmed_at (or the recovery codes)
// reads it as null, as the PHP package's getAttribute() does: the secret
// was never confirmed.
func TestATableWithoutFortifysOtherColumnsReadsThemAsNull(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), withDDL)
	if err := schema.Alter(client.Context(), "users", func(table *schema.Blueprint) {
		table.Text("two_factor_secret").Nullable()
	}); err != nil {
		t.Fatal(err)
	}
	id := createUser(t, client, consoleEmail)
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"two_factor_secret": fortified(t, client, appSecret)}); err != nil {
		t.Fatal(err)
	}

	client.Command("keyring:import fortify").AssertExitCode(1).
		AssertErrorOutputContains(fmt.Sprintf("Failed user %d: its secret was never confirmed and Fortify's confirm option can't be read.", id))

	client.Command("keyring:import fortify --fortify-confirm=off").AssertSuccessful()
	if rows := importedFactors(t, client, id); len(rows) != 1 || rows[0].Factor != "totp" {
		t.Errorf("the import stored %+v, want the authenticator app alone", rows)
	}
}

// Rust's audit (79999b00): the import reads the provider's table, and says
// so, unless told otherwise.
func TestImportingReadsTheProvidersTableUnlessToldOtherwise(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	fortifyUser(t, client, consoleEmail, true, nil)

	client.Command("keyring:import fortify --dry-run").AssertSuccessful().
		AssertErrorOutputContains(`Importing from [users]: each authenticator is filed under [App\Models\User]`).
		AssertErrorOutputMissing("isn't the provider's table")

	client.Command("keyring:import fortify --dry-run --table=users").AssertSuccessful().
		AssertErrorOutputMissing("isn't the provider's table")

	client.Command("keyring:import fortify --dry-run --table=passkeys").
		AssertErrorOutputContains("[passkeys] isn't the provider's table ([users])")
}

func TestOnlyFortifyCanBeImported(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())

	client.Command("keyring:import breeze").AssertExitCode(1).
		AssertErrorOutputContains(`Only "fortify" can be imported for now.`)
}

func TestUnserializingReadsAStringAsPHPWritesIt(t *testing.T) {
	parallel(t)

	for serialized, want := range map[string]string{`s:5:"hello";`: "hello", `s:0:"";`: "", `s:2:"é";`: "é"} {
		if got, ok := keyring.UnserializeStringForTest(serialized); !ok || got != want {
			t.Errorf("%s read as %q, %t", serialized, got, ok)
		}
	}
	for _, serialized := range []string{"hello", `s:6:"hello";`, "i:5;", `s:-1:"";`} {
		if got, ok := keyring.UnserializeStringForTest(serialized); ok {
			t.Errorf("%s read as %q", serialized, got)
		}
	}
}

// laravelPasskey adds a row of laravel/passkeys' table.
func laravelPasskey(t testing.TB, client *laraveltest.Client, id, user int64, name, credentialID, credential string) {
	t.Helper()

	added := time.Date(2025, 12, 1, 10, 0, 0, 0, time.UTC)
	if err := db.Table("passkeys").Insert(client.Context(), db.Values{
		"id": id, "user_id": user, "name": name, "credential_id": credentialID, "credential": credential,
		"last_used_at": added.Add(335*24*time.Hour - 30*time.Minute), "created_at": added, "updated_at": added,
	}); err != nil {
		t.Fatal(err)
	}
}

// recordFor is the key's webauthn-lib CredentialRecord for the user, as
// laravel/passkeys keeps it in its credential column, with change made to
// it first.
func (p *virtualPasskey) recordFor(t testing.TB, client *laraveltest.Client, id int64, change func(record *keyring.PasskeyRecord)) string {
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
		Transports: []string{"hybrid", "internal"}, UserVerified: true,
	}
	if change != nil {
		change(&record)
	}
	stored, err := record.JSON()
	if err != nil {
		t.Fatal(err)
	}

	return stored
}

func TestLaravelPasskeysComeAcrossAndSignIn(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, consoleEmail)
	key := newPasskey(t)
	stored := key.recordFor(t, client, id, nil)
	laravelPasskey(t, client, 1, id, "MacBook", key.credentialID(), stored)

	ran := client.Command("keyring:import fortify").AssertSuccessful()
	if countOf(ran.Stdout, "Passkeys") != 1 || countOf(ran.Stdout, "Passkeys refused at sign in") != 0 {
		t.Fatalf("the import said %q", ran.Stdout)
	}

	rows := importedFactors(t, client, id)
	if len(rows) != 1 || rows[0].Factor != "passkey" || orNil(rows[0].Name) != "MacBook" || !sameJSON(client.Context(), orNil(rows[0].PublicKey), stored) {
		t.Fatalf("the import stored %+v", rows)
	}
	meta := importedMeta(t, rows[0])
	if meta["imported_from"] != "laravel/passkeys" || meta["user_verified"] != true {
		t.Errorf("the passkey's meta is %v", meta)
	}
	if added := time.Date(2025, 12, 1, 10, 0, 0, 0, time.UTC); !rows[0].CreatedAt.Equal(added) || rows[0].LastUsedAt == nil {
		t.Errorf("the passkey was added %v and last used %v, want as laravel/passkeys had it", rows[0].CreatedAt, rows[0].LastUsedAt)
	}

	// It signs in on its own.
	b := browser(client, "Browser 1")
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()

	// Run again, it's already there.
	again := client.Command("keyring:import fortify").AssertSuccessful()
	if countOf(again.Stdout, "Already imported") != 1 || countOf(again.Stdout, "Passkeys") != 0 {
		t.Errorf("the second run said %q", again.Stdout)
	}
}

// A row laravel/passkeys wrote for user 1, whose handle is
// hash_hmac('sha256', 'users|1', ...), laravel/passkeys'
// getPasskeyUserHandle(): a synced passkey from a phone, whose private key
// is the scalar 1, 2, ..., 32.
const (
	laravelPasskeysRow          = `{"publicKeyCredentialId":"bGFyYXZlbC1wYXNza2V5cw","type":"public-key","transports":["hybrid","internal"],"attestationType":"none","trustPath":[],"aaguid":"00000000-0000-0000-0000-000000000000","credentialPublicKey":"pQECAyYgASFYIFFcPW6545a5BNP-yn9U_c0MwemXvzddylFa0KbDtANfIlggRTa-OlDzGPv5pUdZAqIhUCvvDVfgjFOyzApW8X2fk1Q","userHandle":"OGMxNzNiOGU5MGE0NTkwODIxMzMyMmU3YTAyMWE4NDllMDI3YmM1ODVmNzg1MDQ1NmY1YzRmNWM0MTU3MGU5Nw","counter":0,"backupEligible":true,"backupStatus":true,"uvInitialized":true}`
	laravelPasskeysCredentialID = "bGFyYXZlbC1wYXNza2V5cw"
	laravelPasskeysHandle       = "8c173b8e90a45908213322e7a021a849e027bc585f7850456f5c4f5c41570e97"
)

func TestARowLaravelPasskeysWroteComesAcrossAndSignsIn(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := createUser(t, client, consoleEmail)
	laravelPasskey(t, client, 1, id, "iPhone", laravelPasskeysCredentialID, laravelPasskeysRow)

	ran := client.Command("keyring:import fortify").AssertSuccessful()
	if countOf(ran.Stdout, "Passkeys") != 1 || countOf(ran.Stdout, "Passkeys refused at sign in") != 0 {
		t.Fatalf("the import said %q", ran.Stdout)
	}

	rows := importedFactors(t, client, id)
	if len(rows) != 1 || orNil(rows[0].Name) != "iPhone" {
		t.Fatalf("the import stored %+v", rows)
	}
	// As the PHP package's json_encode() of it: the same bytes (semantically
	// equal on MySQL, where passkeys.credential's JSON column sorts keys).
	if got := orNil(rows[0].PublicKey); !sameJSON(client.Context(), got, laravelPasskeysRow) {
		t.Errorf("the record is stored as %s", got)
	}
	var transports []string
	if rows[0].Transports == nil || json.Unmarshal([]byte(*rows[0].Transports), &transports) != nil || strings.Join(transports, ",") != "hybrid,internal" {
		t.Errorf("the transports are stored as %s", orNil(rows[0].Transports))
	}
	if meta := importedMeta(t, rows[0]); meta["imported_from"] != "laravel/passkeys" || meta["user_verified"] != true || len(meta) != 2 {
		t.Errorf("the meta is %v", meta)
	}

	// The key laravel/passkeys registered signs in, answering with
	// laravel/passkeys' user handle and as a synced passkey.
	secret := make([]byte, 32)
	for n := range secret {
		secret[n] = byte(n + 1)
	}
	private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), secret)
	if err != nil {
		t.Fatal(err)
	}
	key := &virtualPasskey{
		id: []byte("laravel-passkeys"), key: private, handle: []byte(laravelPasskeysHandle),
		flags: flagPresent | flagVerified | flagEligible | flagBackedUp, origin: "http://localhost",
	}
	b := browser(client, "Browser 1")
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK().AssertJSONPath("status", "authenticated")
	if !signedIn(t, b) {
		t.Error("the browser isn't signed in")
	}
}

func TestPasskeysItCantImportFailTheRun(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := createUser(t, client, consoleEmail)
	laravelPasskey(t, client, 1, id, "MacBook", "not base64url!", `{"publicKeyCredentialId":"x"}`)
	laravelPasskey(t, client, 2, 999, "Phone", "bm9ib2R5", `{}`)

	client.Command("keyring:import fortify").AssertExitCode(1).
		AssertErrorOutputContains(fmt.Sprintf("Failed passkey 1 of user %d: its credential is in an unexpected format", id)).
		AssertErrorOutputContains("Failed passkey 2 of user 999: that user doesn't exist")
	if rows := importedFactors(t, client, id); len(rows) != 0 {
		t.Errorf("the import stored %+v", rows)
	}
}

func TestAPasskeyWhoseAlgorithmIsntTakenComesAcrossAndIsSaidToBeRefused(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick(func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = []string{"EdDSA"} }))
	id := createUser(t, client, consoleEmail)
	key := newPasskey(t)
	laravelPasskey(t, client, 1, id, "MacBook", key.credentialID(), key.recordFor(t, client, id, nil))

	ran := client.Command("keyring:import fortify").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf(`1 imported passkey signing with ES256 will be refused at sign in: ES256 isn't in WebAuthn.Algorithms. Add "ES256" to that list to keep them working, or their users will need to add a new passkey. User %d.`, id))
	if countOf(ran.Stdout, "Passkeys refused at sign in") != 1 {
		t.Errorf("the import said %q", ran.Stdout)
	}
	if rows := importedFactors(t, client, id); len(rows) != 1 {
		t.Errorf("the refused passkey didn't come across: %+v", rows)
	}
}

func TestAFIDOU2FPasskeyComesAcrossAndIsSaidToNeedTheAppIDExtension(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := createUser(t, client, consoleEmail)
	key := newPasskey(t)
	point, err := key.key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	laravelPasskey(t, client, 1, id, "Security key", key.credentialID(), key.recordFor(t, client, id, func(record *keyring.PasskeyRecord) {
		record.PublicKey = point
	}))

	ran := client.Command("keyring:import fortify").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("1 imported passkey stored as a FIDO U2F key will be refused at sign in: a FIDO U2F key only signs in through the appid extension, which Keyring doesn't send, so their users will need to add a new passkey. User %d.", id))
	if countOf(ran.Stdout, "Passkeys refused at sign in") != 1 || strings.Contains(ran.Stderr, `Add "ES256"`) {
		t.Errorf("the import said %q and %q", ran.Stdout, ran.Stderr)
	}
	if rows := importedFactors(t, client, id); len(rows) != 1 {
		t.Errorf("the refused passkey didn't come across: %+v", rows)
	}
}

func TestNothingComesAcrossWhileTheApplicationHasNoPasskeys(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick(func(cfg *keyring.Config) { cfg.Factors.Passkeys = false }))
	id := createUser(t, client, consoleEmail)
	laravelPasskey(t, client, 1, id, "MacBook", "bGFyYXZlbC1wYXNza2V5cw", `{}`)

	client.Command("keyring:import fortify").AssertExitCode(1).
		AssertErrorOutputContains("Turn Factors.Passkeys on first.")
	if rows := importedFactors(t, client, id); len(rows) != 0 {
		t.Errorf("the import stored %+v", rows)
	}
}

func TestAUserWithAPasskeyAndFortifyGetsThemAll(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := fortifyUser(t, client, consoleEmail, true, fortifyCodes)
	key := newPasskey(t)
	laravelPasskey(t, client, 1, id, "MacBook", key.credentialID(), key.recordFor(t, client, id, nil))

	client.Command("keyring:import fortify").AssertSuccessful()

	rows := importedFactors(t, client, id)
	if len(rows) != 3 || rows[0].Factor != "passkey" || rows[1].Factor != "recovery" || rows[2].Factor != "totp" {
		t.Errorf("the import stored %+v, want the passkey with Fortify's factors", rows)
	}
}

// madeByLaravelPasskeys adds a passkey laravel/passkeys registered for the
// user, as row id, with change made to its record first.
func madeByLaravelPasskeys(t testing.TB, client *laraveltest.Client, row, id int64, change func(record *keyring.PasskeyRecord)) *virtualPasskey {
	t.Helper()

	key := newPasskey(t)
	laravelPasskey(t, client, row, id, "MacBook", key.credentialID(), key.recordFor(t, client, id, change))

	return key
}

// importedPasskeys are the user's passkeys in Keyring.
func importedPasskeys(t testing.TB, client *laraveltest.Client, id int64) []importedRow {
	t.Helper()

	var passkeys []importedRow
	for _, row := range importedFactors(t, client, id) {
		if row.Factor == "passkey" {
			passkeys = append(passkeys, row)
		}
	}

	return passkeys
}

// factorsOf are the factors of the user's sign-in methods in Keyring, in
// order.
func factorsOf(t testing.TB, client *laraveltest.Client, id int64) []string {
	t.Helper()

	var factors []string
	for _, row := range importedFactors(t, client, id) {
		factors = append(factors, row.Factor)
	}

	return factors
}

// rs256Key is an RSA key of so many bits as COSE: its type (RSA), its
// algorithm (RS256), its modulus and its exponent.
func rs256Key(t testing.TB, bits int) []byte {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	modulus := key.N.Bytes()

	return slices.Concat([]byte{0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59, byte(len(modulus) >> 8), byte(len(modulus))},
		modulus, []byte{0x21, 0x43, 0x01, 0x00, 0x01})
}

func TestADryRunCountsPasskeysAndWritesNothing(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := createUser(t, client, consoleEmail)
	madeByLaravelPasskeys(t, client, 1, id, nil)

	ran := client.Command("keyring:import fortify --dry-run").AssertSuccessful().
		AssertErrorOutputContains("Dry run: nothing was written.")
	if count := countOf(ran.Stdout, "Passkeys"); count != 1 {
		t.Errorf("the dry run counted %d passkeys, want 1", count)
	}
	if rows := importedFactors(t, client, id); len(rows) != 0 {
		t.Errorf("a dry run stored %+v", rows)
	}
}

func TestAFailedTwoFactorImportIsFinishedThoughThePasskeyCameAcross(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := fortifyUser(t, client, consoleEmail, true, nil)
	// Not what Fortify writes, so it can't be read.
	unreadable, err := crypt.EncryptString(client.Context(), appSecret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"two_factor_secret": unreadable}); err != nil {
		t.Fatal(err)
	}
	madeByLaravelPasskeys(t, client, 1, id, nil)

	client.Command("keyring:import fortify").AssertExitCode(1)
	if factors := factorsOf(t, client, id); !slices.Equal(factors, []string{"passkey", "totp"}) {
		t.Fatalf("the failed run left %v, want the passkey and the stand-in", factors)
	}

	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"two_factor_secret": fortified(t, client, appSecret)}); err != nil {
		t.Fatal(err)
	}
	client.Command("keyring:import fortify").AssertSuccessful()

	if factors := factorsOf(t, client, id); !slices.Equal(factors, []string{"passkey", "totp"}) {
		t.Fatalf("the second run left %v", factors)
	}
	secret, err := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Where("factor", "=", "totp").Value[*string](client.Context(), "secret")
	if err != nil || secret == nil {
		t.Errorf("the authenticator app has no secret (%v): the stand-in wasn't replaced", err)
	}
}

func TestAPasskeyAnEarlierRunLeftOutStaysOut(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := fortifyUser(t, client, consoleEmail, true, nil)
	laravelPasskey(t, client, 1, id, "MacBook", "YWJjZGVmZ2g", `{}`)

	client.Command("keyring:import fortify").AssertExitCode(1)

	// Mended since, but it can't tell a row that failed from one the user
	// removed, so it stays out, and the run says which.
	if _, err := db.Table("passkeys").Delete(client.Context()); err != nil {
		t.Fatal(err)
	}
	madeByLaravelPasskeys(t, client, 1, id, nil)

	client.Command("keyring:import fortify").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("Skipped passkey 1 of user %d: an earlier import left this out, or they removed it since", id))
	if passkeys := importedPasskeys(t, client, id); len(passkeys) != 0 {
		t.Errorf("the import stored %+v", passkeys)
	}
}

func TestAUserWithSignInMethodsAlreadyKeepsThemOverAPasskey(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := createUser(t, client, consoleEmail)
	addApp(t, client, id, otherSecret, "sha1")
	madeByLaravelPasskeys(t, client, 1, id, nil)

	client.Command("keyring:import fortify").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("Skipped passkey 1 of user %d: they already have sign-in methods in Keyring, so Fortify's are left out", id))
	if passkeys := importedPasskeys(t, client, id); len(passkeys) != 0 {
		t.Errorf("the import stored %+v alongside the user's own", passkeys)
	}
}

func TestAnRSAKeyShorterThanTheAppAllowsIsSaidToBeRefused(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick(func(cfg *keyring.Config) {
		cfg.WebAuthn.Algorithms = []string{"ES256", "RS256"}
		cfg.WebAuthn.MinimumRSABits = 3072
	}))
	id := createUser(t, client, consoleEmail)
	madeByLaravelPasskeys(t, client, 1, id, func(record *keyring.PasskeyRecord) { record.PublicKey = rs256Key(t, 2048) })

	client.Command("keyring:import fortify").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("1 imported passkey signing with RS256 will be refused at sign in: the RSA key is shorter than WebAuthn.MinimumRSABits allows. Lower that (2048 is the least Keyring takes) to keep them working, or their users will need to add a new passkey. User %d.", id))
	if passkeys := importedPasskeys(t, client, id); len(passkeys) != 1 {
		t.Errorf("the refused passkey didn't come across: %+v", passkeys)
	}
}

// mldsaKey is a new ML-DSA public key at the level as COSE: kty AKP, its
// algorithm (-48, -49 or -50), and pub.
func mldsaKey(t testing.TB, params mldsa.Parameters) []byte {
	t.Helper()

	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	algorithm, _ := webauthn.AlgorithmNamed(params.String())
	pub := key.PublicKey().Bytes()

	return slices.Concat([]byte{0xa3, 0x01, 0x07, 0x03, 0x38, byte(-1 - algorithm), 0x20, 0x59, byte(len(pub) >> 8), byte(len(pub))}, pub)
}

func TestAnMLDSAKeyComesAcrossAndIsSaidToBeRefusedUnlessItsLevelIsListed(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick(func(cfg *keyring.Config) {
		cfg.WebAuthn.Algorithms = []string{"ES256", "EdDSA", "ML-DSA-65"}
	}))
	id := createUser(t, client, consoleEmail)
	for row, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		madeByLaravelPasskeys(t, client, int64(row+1), id, func(record *keyring.PasskeyRecord) { record.PublicKey = mldsaKey(t, params) })
	}

	client.Command("keyring:import fortify").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf(`1 imported passkey signing with ML-DSA-44 will be refused at sign in: ML-DSA-44 isn't in WebAuthn.Algorithms. Add "ML-DSA-44" to that list to keep them working, or their users will need to add a new passkey. User %d.`, id)).
		AssertErrorOutputContains(fmt.Sprintf(`1 imported passkey signing with ML-DSA-87 will be refused at sign in: ML-DSA-87 isn't in WebAuthn.Algorithms. Add "ML-DSA-87" to that list to keep them working, or their users will need to add a new passkey. User %d.`, id)).
		AssertErrorOutputMissing("signing with ML-DSA-65")
	if passkeys := importedPasskeys(t, client, id); len(passkeys) != 3 {
		t.Errorf("the import stored %d passkeys, want all 3", len(passkeys))
	}
}

func TestAnMLDSAKeyIsSaidToBeRefusedEvenListedWhereThisBuildHasNoMLDSA(t *testing.T) {
	keyring.WithoutMLDSAForTest(t.Cleanup)
	client := fortifyApp(t, quick(func(cfg *keyring.Config) {
		cfg.WebAuthn.Algorithms = []string{"ES256", "EdDSA", "ML-DSA-65"}
	}))
	id := createUser(t, client, consoleEmail)
	madeByLaravelPasskeys(t, client, 1, id, func(record *keyring.PasskeyRecord) { record.PublicKey = mldsaKey(t, mldsa.MLDSA65()) })

	client.Command("keyring:import fortify").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf(`1 imported passkey signing with ML-DSA-65 will be refused at sign in: this server can't check those signatures, so their users will need to add a new passkey. User %d.`, id))
	if passkeys := importedPasskeys(t, client, id); len(passkeys) != 1 {
		t.Errorf("the import stored %d passkeys, want 1", len(passkeys))
	}
}

func TestAnAKPKeyOfAnotherAlgorithmComesAcrossAndIsSaidToBeRefusedByItsAlgorithm(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := createUser(t, client, consoleEmail)
	// kty 7 (AKP) with algorithm -35, which nothing here checks.
	madeByLaravelPasskeys(t, client, 1, id, func(record *keyring.PasskeyRecord) {
		record.PublicKey = []byte{0xa2, 0x01, 0x07, 0x03, 0x38, 0x22}
	})

	client.Command("keyring:import fortify").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("1 imported passkey signing with COSE algorithm -35 will be refused at sign in: this server can't check those signatures, so their users will need to add a new passkey. User %d.", id)).
		AssertErrorOutputMissing("can't be read")
}

func TestAPasskeyWhoseKeyCantBeReadComesAcrossAndIsSaidToBeRefused(t *testing.T) {
	parallel(t)

	client := fortifyApp(t, quick())
	id := createUser(t, client, consoleEmail)
	// Not CBOR, CBOR that isn't a key, and a key that names no algorithm.
	for row, key := range [][]byte{{0xff, 0x00}, {0x01}, {0xa1, 0x01, 0x02}} {
		madeByLaravelPasskeys(t, client, int64(row+1), id, func(record *keyring.PasskeyRecord) { record.PublicKey = key })
	}

	client.Command("keyring:import fortify").AssertSuccessful().
		AssertErrorOutputContains(fmt.Sprintf("3 imported passkeys signing with a key that can't be read will be refused at sign in: this server can't check those signatures, so their users will need to add a new passkey. User %d.", id))
	if passkeys := importedPasskeys(t, client, id); len(passkeys) != 3 {
		t.Errorf("the import stored %d passkeys, want all 3", len(passkeys))
	}
}

func TestANameThatIsntValidTextComesAcrossAsWhatCanBeRead(t *testing.T) {
	parallel(t)

	// PostgreSQL refuses to store text that isn't UTF-8.
	if os.Getenv("KEYRING_TEST_DATABASE_URL") != "" {
		t.Skip("only SQLite keeps text that isn't UTF-8")
	}

	client := fortifyApp(t, quick())
	id := createUser(t, client, consoleEmail)
	madeByLaravelPasskeys(t, client, 1, id, nil)
	if _, err := db.Exec(client.Context(), "update passkeys set name = cast(x'4d6163426f6f6b20ff00' as text)"); err != nil {
		t.Fatal(err)
	}

	client.Command("keyring:import fortify").AssertSuccessful()

	if passkeys := importedPasskeys(t, client, id); len(passkeys) != 1 || orNil(passkeys[0].Name) != "MacBook ?" {
		t.Errorf("the passkey came across as %+v, want named \"MacBook ?\"", passkeys)
	}
}
