package keyring_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/routing"
	"go.laravel.com/session"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/totp"
	"keyringauth.com/go/webauthn"
)

// Managing sign-in methods under /user/authenticators: adding one (begin,
// then confirm), renaming it, choosing the default, removing it, and the
// freeze that keeps a stolen session from swapping the owner's out.

// managingAuthenticators turns the routes on.
func managingAuthenticators(cfg *keyring.Config) {
	cfg.Features.ManageAuthenticators = true
}

// managing is an application that manages sign-in methods, with routes
// that sign taylor@example.test in with the password alone, or with the
// password and an app.
func managing(t testing.TB, configure ...func(cfg *keyring.Config)) *laraveltest.Client {
	t.Helper()

	return managingWith(t, nil, configure...)
}

// managingWith is managing with options of a test's own.
func managingWith(t testing.TB, options []laraveltest.Option, configure ...func(cfg *keyring.Config)) *laraveltest.Client {
	t.Helper()

	// The keyring limiter's six presses a minute would cut most tests
	// short: one of its own checks it.
	k := quick(append([]func(cfg *keyring.Config){managingAuthenticators, func(cfg *keyring.Config) { cfg.Limits.Forms = 0 }}, configure...)...)

	return managingUnder(t, k, options)
}

// managingUnder is managingWith with the Keyring given, which should
// manage sign-in methods.
func managingUnder(t testing.TB, k *keyring.Keyring[user], options []laraveltest.Option) *laraveltest.Client {
	t.Helper()

	return newApp(t, k, append(options, webRoutes(func(route *routing.Router) {
		route.Post("/sign-in-with-password", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := keyring.SignInForTest(r, found); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
		route.Post("/sign-in-at-aal2", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := keyring.SignInProvingForTest(r, found, r.URL.Query().Get("totp")); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
		route.Get("/methods", func(r *web.Request) *web.Response {
			methods, err := keyring.From[user](r).SignInMethods(r, auth.User[user](r))
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(methods)
		})
		route.Get("/session-has", func(r *web.Request) *web.Response {
			return web.JSON(map[string]bool{"has": r.Session().Has(r.URL.Query().Get("key"))})
		})
		route.Post("/save-enrollment-detour", func(r *web.Request) *web.Response {
			var saved map[string]any
			if err := json.Unmarshal([]byte(r.URL.Query().Get("detour")), &saved); err != nil {
				return web.Fail(err)
			}
			r.Session().Put("keyring.continue_after_enrollment", saved)

			return web.NoContent()
		})
	}))...)
}

// withPassword is a browser signed in as taylor@example.test with the
// password alone.
func withPassword(t testing.TB, client *laraveltest.Client) *laraveltest.Client {
	t.Helper()

	b := browser(client, "Browser 1")
	b.PostJSON("/sign-in-with-password", map[string]any{}).AssertNoContent()

	return b
}

// withApp is a browser signed in as taylor@example.test with the password
// and the app.
func withApp(t testing.TB, client *laraveltest.Client, app string) *laraveltest.Client {
	t.Helper()

	b := browser(client, "Browser 1")
	b.PostJSON("/sign-in-at-aal2?totp="+app, map[string]any{}).AssertNoContent()

	return b
}

// addAppAgo gives the user an authenticator app with appSecret, added
// daysAgo days ago, and returns its ID.
func addAppAgo(t testing.TB, client *laraveltest.Client, id int64, daysAgo int) string {
	t.Helper()

	app := addApp(t, client, id, appSecret, "sha1")
	backdate(t, client, app, daysAgo)

	return app
}

// backdate moves an authenticator's created_at daysAgo days back.
func backdate(t testing.TB, client *laraveltest.Client, id string, daysAgo int) {
	t.Helper()

	at := date.Now(client.Context()).UTC().Truncate(time.Second).AddDate(0, 0, -daysAgo)
	if _, err := db.Table("keyring_authenticators").Where("id", "=", id).Update(client.Context(), db.Values{"created_at": at, "confirmed_at": at}); err != nil {
		t.Fatal(err)
	}
}

// managedRow is a keyring_authenticators row as these tests read it.
type managedRow struct {
	ID           string  `db:"id"`
	Type         string  `db:"authenticatable_type"`
	Factor       string  `db:"factor"`
	Name         string  `db:"name"`
	Secret       *string `db:"secret"`
	CredentialID *string `db:"credential_id"`
	PublicKey    *string `db:"public_key"`
	SignCount    int64   `db:"sign_count"`
	AAGUID       *string `db:"aaguid"`
	Attestation  *string `db:"attestation"`
	Transports   *string `db:"transports"`
	Meta         *string `db:"meta"`
	IsDefault    bool    `db:"is_default"`
	Confirmed    *string `db:"confirmed_at"`
	Created      *string `db:"created_at"`
	LastUsed     *string `db:"last_used_at"`
}

// managedRows are the user's rows, oldest first.
func managedRows(t testing.TB, client *laraveltest.Client, id int64) []managedRow {
	t.Helper()

	as := textCast(client.Context())
	rows, err := db.Select[managedRow](client.Context(), `select id, authenticatable_type, factor, name, secret, credential_id, public_key,
		sign_count, cast(aaguid as `+as+`) as aaguid, attestation, transports, meta, is_default, cast(confirmed_at as `+as+`) as confirmed_at,
		cast(created_at as `+as+`) as created_at, cast(last_used_at as `+as+`) as last_used_at
		from keyring_authenticators where authenticatable_id = ? order by created_at, id`, id)
	if err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		rows[i].Transports = compactJSON(client.Context(), rows[i].Transports)
		rows[i].Meta = compactJSON(client.Context(), rows[i].Meta)
	}

	return rows
}

// rowOf is the user's one row of the factor.
func rowOf(t testing.TB, client *laraveltest.Client, id int64, factor string) managedRow {
	t.Helper()

	var found []managedRow
	for _, row := range managedRows(t, client, id) {
		if row.Factor == factor {
			found = append(found, row)
		}
	}
	if len(found) != 1 {
		t.Fatalf("the user has %d %s rows, want one", len(found), factor)
	}

	return found[0]
}

// decrypted is a stored secret in plain text.
func decrypted(t testing.TB, client *laraveltest.Client, secret *string) string {
	t.Helper()

	if secret == nil {
		t.Fatal("there's no secret")
	}
	plain, err := crypt.DecryptString(client.Context(), *secret)
	if err != nil {
		t.Fatal(err)
	}

	return plain
}

// loggedTypes are the security log's entry types, oldest first.
func loggedTypes(t testing.TB, client *laraveltest.Client) []string {
	t.Helper()

	return typesOf(events(t, client))
}

// count is how many of the types are kind.
func count(types []string, kind string) int {
	n := 0
	for _, t := range types {
		if t == kind {
			n++
		}
	}

	return n
}

// assertErrorOn checks a 422 with message on field.
func assertErrorOn(t testing.TB, res *webtest.Response, field, message string) {
	t.Helper()

	res.AssertUnprocessable().AssertJSONPath("errors."+field+".0", message)
}

// beganApp begins adding an app and returns its secret.
func beganApp(t testing.TB, b *laraveltest.Client, body map[string]any) string {
	t.Helper()

	res := b.PostJSON("/user/authenticators/totp", body).AssertOK()

	return res.JSON[struct {
		Enrollment struct {
			Secret string `json:"secret"`
		} `json:"enrollment"`
	}]().Enrollment.Secret
}

// codeFor is the code an app with the secret shows now, offset steps on.
func codeFor(t testing.TB, client *laraveltest.Client, secret string, offset int64) string {
	t.Helper()

	key, ok := totp.Key(secret)
	if !ok {
		t.Fatalf("%q isn't a secret", secret)
	}

	return totp.Code(key, totp.SHA1, totp.Timestep(client.Now())+offset)
}

// attest answers creation options as navigator.credentials.create() does
// with a "none" attestation, from origin, with the flags the key has.
func (p *virtualPasskey) attest(t testing.TB, options map[string]any, origin string) map[string]any {
	t.Helper()

	user, _ := options["user"].(map[string]any)
	handle, _ := webauthn.DecodeNoPadding(user["id"].(string))
	p.handle = handle

	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": options["challenge"], "origin": origin, "crossOrigin": false})
	rp, _ := options["rp"].(map[string]any)
	hash := sha256.Sum256([]byte(rp["id"].(string)))
	point, err := p.key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	authData := slices.Concat(hash[:], []byte{p.flags | 0x40}, binary.BigEndian.AppendUint32(nil, 0),
		make([]byte, 16), binary.BigEndian.AppendUint16(nil, uint16(len(p.id))), p.id, webauthn.ES256Key(point[1:33], point[33:]))
	object := slices.Concat([]byte{0xa3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x59},
		binary.BigEndian.AppendUint16(nil, uint16(len(authData))), authData)

	return map[string]any{
		"id": p.credentialID(), "rawId": p.credentialID(), "type": "public-key",
		"response": map[string]any{"clientDataJSON": webauthn.Encode(clientData), "attestationObject": webauthn.Encode(object), "transports": []any{"internal", "hybrid"}},
	}
}

// creationOptions begins adding a passkey and returns its options.
func creationOptions(t testing.TB, b *laraveltest.Client, body map[string]any) map[string]any {
	t.Helper()

	return b.PostJSON("/user/authenticators/passkey", body).AssertOK().JSON[struct {
		Enrollment struct {
			Options map[string]any `json:"options"`
		} `json:"enrollment"`
	}]().Enrollment.Options
}

func TestMLDSAIsOfferedOnlyWhereItsListedInTheListsOrder(t *testing.T) {
	parallel(t)

	for algorithms, want := range map[string]string{
		"":                              `[{"alg":-7,"type":"public-key"},{"alg":-8,"type":"public-key"}]`,
		"ML-DSA-65,ES256,EdDSA":         `[{"alg":-49,"type":"public-key"},{"alg":-7,"type":"public-key"},{"alg":-8,"type":"public-key"}]`,
		"ES256,ML-DSA-44,ML-DSA-87":     `[{"alg":-7,"type":"public-key"},{"alg":-48,"type":"public-key"},{"alg":-50,"type":"public-key"}]`,
		"ML-DSA-87,ML-DSA-65,ML-DSA-44": `[{"alg":-50,"type":"public-key"},{"alg":-49,"type":"public-key"},{"alg":-48,"type":"public-key"}]`,
	} {
		t.Run(algorithms, func(t *testing.T) {
			client := managing(t, func(cfg *keyring.Config) {
				if algorithms != "" {
					cfg.WebAuthn.Algorithms = strings.Split(algorithms, ",")
				}
			})
			createUser(t, client, "taylor@example.test")
			options := creationOptions(t, withPassword(t, client), map[string]any{"password": password})

			if params, _ := json.Marshal(options["pubKeyCredParams"]); string(params) != want {
				t.Errorf("%s, want %s", params, want)
			}
		})
	}
}

func TestMLDSAIsntOfferedWhereThisBuildHasNoMLDSA(t *testing.T) {
	keyring.WithoutMLDSAForTest(t.Cleanup)
	client := managing(t, func(cfg *keyring.Config) {
		cfg.WebAuthn.Algorithms = []string{"ML-DSA-65", "ES256"}
	})
	createUser(t, client, "taylor@example.test")
	options := creationOptions(t, withPassword(t, client), map[string]any{"password": password})

	if params, _ := json.Marshal(options["pubKeyCredParams"]); string(params) != `[{"alg":-7,"type":"public-key"}]` {
		t.Errorf("%s, want ES256 alone", params)
	}
}

func TestAPasswordOnlyAccountGivesItsPasswordToBeginAddingAnApp(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	assertErrorOn(t, b.PostJSON("/user/authenticators/totp", map[string]any{}), "password", "Enter your password to add this sign-in method.")
	assertErrorOn(t, b.PostJSON("/user/authenticators/totp", map[string]any{"password": wrong}), "password", "The password is incorrect.")

	res := b.PostJSON("/user/authenticators/totp", map[string]any{"password": password}).AssertOK()
	body := res.JSON[map[string]any]()
	enrollment, _ := body["enrollment"].(map[string]any)
	if body["status"] != "enrollment-started" || body["factor"] != "totp" || body["message"] != "Finish setting up your new sign-in method." {
		t.Fatalf("%v", body)
	}
	secret, _ := enrollment["secret"].(string)
	if !regexp.MustCompile(`^[A-Z2-7]{32}$`).MatchString(secret) || enrollment["algorithm"] != "SHA1" {
		t.Fatalf("%v", enrollment)
	}
	if url := enrollment["url"]; url != "otpauth://totp/Laravel:taylor%40example.test?secret="+secret+"&issuer=Laravel&algorithm=SHA1&digits=6&period=30" {
		t.Fatalf("the URL is %v", url)
	}
	if qr, _ := enrollment["qr"].(string); !strings.HasPrefix(qr, `<svg xmlns="http://www.w3.org/2000/svg" version="1.1" width="192" height="192"`) || !strings.HasSuffix(qr, "</svg>") {
		t.Fatalf("the QR code is %q", qr)
	}

	refused := loggedOf(t, client, "enrollment_refused")
	if len(refused) != 2 || *refused[0].Factor != "totp" || *refused[0].Meta != `{"reason":"password"}` || *refused[0].AuthenticatableID != id {
		t.Fatalf("%+v", refused)
	}
	// The wrong password counts as a failed password, as at a step-up.
	if failed := loggedOf(t, client, "factor_failed"); len(failed) != 1 || *failed[0].Factor != "password" {
		t.Fatalf("%+v", failed)
	}
}

func TestARightCodeAddsTheAppAsThePHPPackageStoresItWithRecoveryCodes(t *testing.T) {
	parallel(t)

	client := managing(t)
	client.FreezeSecond()
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password, "name": "  Phone  "})

	assertErrorOn(t, b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": "000000"}), "code", "That didn't work. Check it and try again.")
	assertErrorOn(t, b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0), "name": strings.Repeat("x", 65)}), "name", "The name field must not be greater than 64 characters.")

	res := b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK()
	body := res.JSON[map[string]any]()
	added, _ := body["authenticator"].(map[string]any)
	codes, _ := body["recoveryCodes"].([]any)
	now := client.Now().UTC().Format("2006-01-02T15:04:05+00:00")
	if body["status"] != "authenticator-added" || added["factor"] != "totp" || added["name"] != "Phone" || added["createdAt"] != now || added["lastUsedAt"] != nil || len(codes) != 8 {
		t.Fatalf("%v", body)
	}
	if _, has := body["continue"]; has {
		t.Fatalf("%v", body)
	}

	app := rowOf(t, client, id, "totp")
	step := totp.Timestep(client.Now())
	if app.ID != added["id"] || app.Type != `App\Models\User` || app.Name != "Phone" || decrypted(t, client, app.Secret) != secret || !app.IsDefault ||
		!sameJSON(client.Context(), text(app.Meta), `{"last_timestep":`+itoa(step)+`,"algorithm":"sha1"}`) || app.LastUsed != nil || app.SignCount != 0 {
		t.Fatalf("%+v", app)
	}
	set := rowOf(t, client, id, "recovery")
	var hashes []string
	if err := json.Unmarshal([]byte(decrypted(t, client, set.Secret)), &hashes); err != nil || len(hashes) != 8 || set.Name != "Recovery codes" || set.IsDefault || set.Meta != nil {
		t.Fatalf("%+v %v", set, hashes)
	}

	// It's confirmed once.
	assertErrorOn(t, b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}), "code", "Setting this up took too long. Please start again.")

	types := loggedTypes(t, client)
	if count(types, "authenticator_added") != 1 || count(types, "recovery_codes_generated") != 1 || count(types, "enrollment_refused") != 1 {
		t.Fatalf("%v", types)
	}
	if logged := loggedOf(t, client, "authenticator_added"); *logged[0].Meta != `{"name":"Phone"}` || *logged[0].Factor != "totp" {
		t.Fatalf("%+v", logged)
	}
	var subjects []string
	for _, email := range queuedTo(fake, "taylor@example.test") {
		subjects = append(subjects, email.Subject)
	}
	if !slices.Contains(subjects, "A sign-in method was added") || !slices.Contains(subjects, "New recovery codes were made for your account") {
		t.Fatalf("%v", subjects)
	}

	// A recovery code made now signs in.
	next := browser(client, "Browser 2")
	passwordStep(t, next, "taylor@example.test")
	answer(next, "recovery", codes[0].(string)).AssertOK()
}

func TestAnAddedAppIsAskedForAtTheNextSignIn(t *testing.T) {
	parallel(t)

	client := managing(t)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password})
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK()

	next := browser(client, "Browser 2")
	passwordStep(t, next, "taylor@example.test")
	next.GetJSON("/login/challenge").AssertOK().AssertJSONPath("props.factor", "totp")
	// The step the confirm spent is spent.
	answer(next, "totp", codeFor(t, client, secret, 0)).AssertUnprocessable()
	client.Travel(30 * time.Second)
	answer(next, "totp", codeFor(t, client, secret, 0)).AssertOK()
}

func TestAddingMovesTheSessionOnAndCountsTheNewMethodAsVerified(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	before := sessionRows(t, client)
	secret := beganApp(t, b, map[string]any{"password": password})
	res := b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK()

	if res.Cookie(sessionCookie(client)) == nil {
		t.Fatal("the session kept its ID")
	}
	rows := sessionRows(t, client)
	open := slices.IndexFunc(rows, func(row sessionRow) bool { return row.RevokedAt == nil })
	if len(rows) != len(before)+1 || open < 0 || rows[open].Assurance != 2 || rows[open].Origin == nil || *rows[open].Origin != before[0].ID {
		t.Fatalf("%+v", rows)
	}
	if rows := managedRows(t, client, id); len(rows) != 2 {
		t.Fatalf("%+v", rows)
	}
}

func TestAFactorThatCantBeAddedIsA404AndAStaleVerificationA423(t *testing.T) {
	parallel(t)

	client := managing(t)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	for _, factor := range []string{"password", "sso", "email-code", "nothing"} {
		b.PostJSON("/user/authenticators/"+factor, map[string]any{"password": password}).AssertNotFound()
		b.PostJSON("/user/authenticators/"+factor+"/confirm", map[string]any{}).AssertNotFound()
	}

	client.Travel(16 * time.Minute)
	b.PostJSON("/user/authenticators/totp", map[string]any{"password": password}).AssertStatus(423).AssertJSONPath("page", "confirm")
}

func TestWithoutTheFeatureTheRoutesArentThere(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/sign-in-with-password", func(r *web.Request) *web.Response {
			found, _ := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			_ = keyring.SignInForTest(r, found)

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	b.PostJSON("/user/authenticators/totp", map[string]any{"password": password}).AssertNotFound()
}

func TestAnUnverifiedAddressCantAddAMethod(t *testing.T) {
	parallel(t)

	client := managing(t, func(cfg *keyring.Config) { cfg.Features.EmailVerification = true })
	createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Update(client.Context(), db.Values{"email_verified_at": nil}); err != nil {
		t.Fatal(err)
	}
	b := withPassword(t, client)

	b.PostJSON("/user/authenticators/totp", map[string]any{"password": password}).
		AssertForbidden().AssertJSONPath("message", "Please verify your email address before adding a sign-in method.")
	if refused := loggedOf(t, client, "enrollment_refused"); len(refused) != 1 || *refused[0].Meta != `{"reason":"not_allowed"}` {
		t.Fatalf("%+v", refused)
	}
}

func TestTheApplicationCanSayWhoMayAddAMethod(t *testing.T) {
	parallel(t)

	k := quick(managingAuthenticators)
	k.AllowEnrollmentWhen(func(_ context.Context, u *user) bool { return u.Name != "Taylor" })
	client := newApp(t, k, webRoutes(func(route *routing.Router) {
		route.Post("/sign-in-with-password", func(r *web.Request) *web.Response {
			found, _ := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			_ = keyring.SignInForTest(r, found)

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")

	withPassword(t, client).PostJSON("/user/authenticators/totp", map[string]any{"password": password}).AssertForbidden()
}

func TestAPasskeyIsAddedAsWebauthnLibStoresItAndSignsInAlone(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	existing := newPasskey(t)
	existing.add(t, client, id, nil)
	b := browser(client, "Browser 1")
	signInWithPasskey(b, existing.assert(t, loginOptions(t, b))).AssertOK()

	// The passkey is new, so the password is asked for.
	assertErrorOn(t, b.PostJSON("/user/authenticators/passkey", map[string]any{}), "password", "Enter your password to add this sign-in method.")
	options := creationOptions(t, b, map[string]any{"password": password})
	handle, err := keyring.From[user](client.Context()).UserHandle(client.Context(), &user{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	rp, _ := options["rp"].(map[string]any)
	holder, _ := options["user"].(map[string]any)
	selection, _ := options["authenticatorSelection"].(map[string]any)
	excluded, _ := options["excludeCredentials"].([]any)
	if rp["id"] != "localhost" || rp["name"] != "localhost" || holder["id"] != webauthn.Encode(handle) || holder["name"] != "taylor@example.test" || holder["displayName"] != "Taylor" ||
		selection["residentKey"] != "required" || selection["userVerification"] != "required" || selection["requireResidentKey"] != true ||
		options["attestation"] != "none" || options["timeout"] != float64(60000) || len(excluded) != 1 {
		t.Fatalf("%v", options)
	}
	if params, _ := json.Marshal(options["pubKeyCredParams"]); string(params) != `[{"alg":-7,"type":"public-key"},{"alg":-8,"type":"public-key"}]` {
		t.Fatalf("%s", params)
	}

	key := newPasskey(t)
	res := b.PostJSON("/user/authenticators/passkey/confirm", map[string]any{"credential": key.attest(t, options, key.origin), "name": "Laptop"}).AssertOK()
	res.AssertJSONPath("authenticator.factor", "passkey").AssertJSONPath("authenticator.name", "Laptop")
	if codes, _ := res.JSON[map[string]any]()["recoveryCodes"].([]any); len(codes) != 8 {
		t.Fatalf("%v", codes)
	}

	var row managedRow
	for _, found := range managedRows(t, client, id) {
		if found.Name == "Laptop" {
			row = found
		}
	}
	if *row.CredentialID != key.credentialID() || *row.AAGUID != "00000000-0000-0000-0000-000000000000" || *row.Transports != `["internal","hybrid"]` || row.Attestation != nil ||
		!sameJSON(client.Context(), text(row.Meta), `{"user_verified":true,"backup_eligible":false,"backed_up":false}`) || row.IsDefault {
		t.Fatalf("%+v", row)
	}
	point, _ := key.key.PublicKey.Bytes()
	want := `{"publicKeyCredentialId":"` + key.credentialID() + `","type":"public-key","transports":["internal","hybrid"],"attestationType":"none","trustPath":[],` +
		`"aaguid":"00000000-0000-0000-0000-000000000000","credentialPublicKey":"` + webauthn.Encode(webauthn.ES256Key(point[1:33], point[33:])) + `","userHandle":"` +
		webauthn.Encode(handle) + `","counter":0,"backupEligible":false,"backupStatus":false,"uvInitialized":true}`
	if *row.PublicKey != want {
		t.Fatalf("the record is\n%s\nwant\n%s", *row.PublicKey, want)
	}

	signInWithPasskey(browser(client, "Browser 2"), key.assert(t, loginOptions(t, browser(client, "Browser 3")))).AssertStatus(422)
	alone := browser(client, "Browser 2")
	signInWithPasskey(alone, key.assert(t, loginOptions(t, alone))).AssertOK()
}

func TestANewPasskeyExcludesTheUsersKeysButNotALinkedSingleSignOnAccount(t *testing.T) {
	parallel(t)

	client := managing(t, ssoOn)
	id := createUser(t, client, "taylor@example.test")
	existing := newPasskey(t)
	existing.add(t, client, id, nil)
	sum := sha256.Sum256([]byte(idpIssuer + "\x00taylor"))
	addAuthenticator(t, client, id, db.Values{"factor": "sso", "name": "IdP", "credential_id": "sso:" + hexOf(sum[:])})
	b := browser(client, "Browser 1")
	signInWithPasskey(b, existing.assert(t, loginOptions(t, b))).AssertOK()
	// Keys a PHP application began adding and never confirmed, of factors
	// Keyring for Go doesn't have (a security key, and a second kind of key
	// under a key of its own), are keys all the same.
	addAuthenticator(t, client, id, db.Values{"factor": "security-key", "name": "Security key", "credential_id": "c2VjdXJpdHkta2V5", "public_key": "{}", "confirmed_at": nil})
	addAuthenticator(t, client, id, db.Values{"factor": "backup-key", "name": "Backup key", "credential_id": "YmFja3VwLWtleQ", "public_key": "{}", "confirmed_at": nil})

	excluded, _ := creationOptions(t, b, map[string]any{"password": password})["excludeCredentials"].([]any)
	ids := []string{}
	for _, descriptor := range excluded {
		id, _ := descriptor.(map[string]any)["id"].(string)
		ids = append(ids, id)
	}
	slices.Sort(ids)
	want := []string{existing.credentialID(), "c2VjdXJpdHkta2V5", "YmFja3VwLWtleQ"}
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Fatalf("%v", excluded)
	}
}

func TestAPasskeyFromAnotherOriginIsRefusedAndSpendsTheOptions(t *testing.T) {
	parallel(t)

	client := managing(t)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	options := creationOptions(t, b, map[string]any{"password": password})
	key := newPasskey(t)

	assertErrorOn(t, b.PostJSON("/user/authenticators/passkey/confirm", map[string]any{"credential": key.attest(t, options, "https://elsewhere.test")}), "credential", "That didn't work. Check it and try again.")
	assertErrorOn(t, b.PostJSON("/user/authenticators/passkey/confirm", map[string]any{"credential": key.attest(t, options, key.origin)}), "credential", "Setting this up took too long. Please start again.")
	if refused := loggedOf(t, client, "enrollment_refused"); len(refused) != 1 || *refused[0].Meta != `{"reason":"invalid"}` {
		t.Fatalf("%+v", refused)
	}
}

func TestAKeySomebodyHasAlreadyIsntAddedAgain(t *testing.T) {
	parallel(t)

	client := managing(t)
	createUser(t, client, "taylor@example.test")
	other := createUser(t, client, "other@example.test")
	key := newPasskey(t)
	key.add(t, client, other, nil)
	b := withPassword(t, client)

	options := creationOptions(t, b, map[string]any{"password": password})
	assertErrorOn(t, b.PostJSON("/user/authenticators/passkey/confirm", map[string]any{"credential": key.attest(t, options, key.origin)}), "credential", "That didn't work. Check it and try again.")
}

func TestRecoveryCodesReplaceTheOldSetAndBackUpAnotherFactor(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	old := addRecoverySet(t, client, id, `["`+strings.Repeat("0", 64)+`"]`)
	b := withApp(t, client, app)

	begun := b.PostJSON("/user/authenticators/recovery", map[string]any{}).AssertOK().JSON[struct {
		Enrollment struct {
			Codes []string `json:"codes"`
		} `json:"enrollment"`
	}]()
	if len(begun.Enrollment.Codes) != 8 {
		t.Fatalf("%v", begun)
	}
	res := b.PostJSON("/user/authenticators/recovery/confirm", map[string]any{}).AssertOK()
	res.AssertJSONPath("authenticator.factor", "recovery").AssertJSONPath("authenticator.remaining", float64(8)).AssertJSONPath("authenticator.replace", false)
	if _, has := res.JSON[map[string]any]()["recoveryCodes"]; has {
		t.Fatal("new recovery codes came with more")
	}

	set := rowOf(t, client, id, "recovery")
	if set.ID == old {
		t.Fatal("the old set is still there")
	}
	types := loggedTypes(t, client)
	if count(types, "recovery_codes_generated") != 1 || count(types, "authenticator_added") != 0 {
		t.Fatalf("%v", types)
	}

	next := browser(client, "Browser 2")
	passwordStep(t, next, "taylor@example.test")
	answer(next, "recovery", begun.Enrollment.Codes[0]).AssertOK()

	// Without a factor to back up, none are kept.
	lone := createUser(t, client, "lone@example.test")
	_ = lone
	c := browser(client, "Browser 3")
	signIn(c, "lone@example.test", password).AssertOK()
	c.PostJSON("/user/authenticators/recovery", map[string]any{}).AssertOK()
	assertErrorOn(t, c.PostJSON("/user/authenticators/recovery/confirm", map[string]any{}), "authenticator", "Recovery codes back up another second factor. Add one first, like an authenticator app or a passkey.")
}

func TestAnEnrollmentIsConfirmedOnceWhicheverCopyOfTheSessionBringsIt(t *testing.T) {
	parallel(t)

	// A store whose session the test can put back as it was, as a copy of
	// a cookie-driver session, or one saved late, would bring it.
	store := session.NewMemoryStore(time.Hour)
	client := managingWith(t, []laraveltest.Option{
		laraveltest.Env(map[string]string{"SESSION_DRIVER": "kept"}),
		laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.SessionStores = map[string]session.Store{"kept": store}
		}),
	})
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	b := withApp(t, client, app)

	begun := b.PostJSON("/user/authenticators/recovery", map[string]any{}).AssertOK()
	sessionID := sessionIDAt(t, begun)
	kept, err := store.Read(client.Context(), sessionID)
	if err != nil || kept == nil {
		t.Fatalf("the session wasn't kept (%v)", err)
	}
	b.PostJSON("/user/authenticators/recovery/confirm", map[string]any{}).AssertOK()
	before := rowOf(t, client, id, "recovery")

	if err := store.Write(client.Context(), sessionID, kept, session.Write{Existing: true}); err != nil {
		t.Fatal(err)
	}
	assertErrorOn(t, b.PostJSON("/user/authenticators/recovery/confirm", map[string]any{}), "code", "Setting this up took too long. Please start again.")
	if after := rowOf(t, client, id, "recovery"); after.ID != before.ID {
		t.Fatal("the copy brought its set back")
	}
}

func TestAnEnrollmentRunsOut(t *testing.T) {
	parallel(t)

	client := managing(t, func(cfg *keyring.Config) { cfg.EnrollmentsFor = time.Minute })
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password})

	client.Travel(time.Minute + time.Second)
	assertErrorOn(t, b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}), "code", "Setting this up took too long. Please start again.")
}

func TestASignInForgetsWhatWasBeingAdded(t *testing.T) {
	parallel(t)

	client := managing(t)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password})

	// Signed in again on the same browser, as anyone.
	b.PostJSON("/sign-in-with-password", map[string]any{}).AssertNoContent()
	assertErrorOn(t, b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}), "code", "Setting this up took too long. Please start again.")
}

func TestRenamingAndChoosingTheDefault(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	other := addApp(t, client, id, otherSecret, "sha1")
	set := addRecoverySet(t, client, id, `["`+strings.Repeat("0", 64)+`"]`)
	if _, err := db.Table("keyring_authenticators").Where("id", "=", other).Update(client.Context(), db.Values{"is_default": true}); err != nil {
		t.Fatal(err)
	}
	b := withApp(t, client, app)

	res := b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": " Work phone ", "default": true}).AssertOK()
	body := res.JSON[map[string]any]()
	if body["status"] != "authenticator-updated" || body["message"] != "Sign-in method updated." {
		t.Fatalf("%v", body)
	}
	res.AssertJSONPath("authenticator.id", app).AssertJSONPath("authenticator.name", "Work phone").AssertJSONPath("authenticator.factor", "totp")
	if row := rowOf2(t, client, app); row.Name != "Work phone" || !row.IsDefault {
		t.Fatalf("%+v", row)
	}
	if row := rowOf2(t, client, other); row.IsDefault {
		t.Fatal("the other app is still the default")
	}

	// Making the default the default again keeps it, where the PHP
	// package's model, finding nothing changed, would leave it unset.
	b.PatchJSON("/user/authenticators/"+app, map[string]any{"default": true}).AssertOK()
	if row := rowOf2(t, client, app); !row.IsDefault {
		t.Fatal("the default stopped being it")
	}

	assertErrorOn(t, b.PatchJSON("/user/authenticators/"+set, map[string]any{"default": true}), "default", "The default field is prohibited.")
	assertErrorOn(t, b.PatchJSON("/user/authenticators/"+app, map[string]any{"default": "yes"}), "default", "The default field must be true or false.")
	assertErrorOn(t, b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": strings.Repeat("x", 65)}), "name", "The name field must not be greater than 64 characters.")
	assertErrorOn(t, b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": "a\x00b"}), "name", "The name has characters that aren't valid text.")
	assertErrorOn(t, b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": ""}), "name", "The name field must be a string.")
}

// rowOf2 is one row by its ID.
func rowOf2(t testing.TB, client *laraveltest.Client, id string) managedRow {
	t.Helper()

	as := textCast(client.Context())
	row, err := db.SelectOne[managedRow](client.Context(), `select id, authenticatable_type, factor, name, secret, credential_id, public_key, sign_count,
		cast(aaguid as `+as+`) as aaguid, attestation, transports, meta, is_default, cast(confirmed_at as `+as+`) as confirmed_at,
		cast(created_at as `+as+`) as created_at, cast(last_used_at as `+as+`) as last_used_at from keyring_authenticators where id = ?`, id)
	if err != nil {
		t.Fatal(err)
	}
	row.Transports = compactJSON(client.Context(), row.Transports)
	row.Meta = compactJSON(client.Context(), row.Meta)

	return row
}

func TestSomeoneElsesAuthenticatorIsA404AndGoesOnRecord(t *testing.T) {
	parallel(t)

	client := managing(t)
	createUser(t, client, "taylor@example.test")
	owner := createUser(t, client, "owner@example.test")
	theirs := addApp(t, client, owner, appSecret, "sha1")
	b := withPassword(t, client)

	b.PatchJSON("/user/authenticators/"+theirs, map[string]any{"name": "Mine now"}).AssertNotFound()
	b.DeleteJSON("/user/authenticators/"+theirs, map[string]any{}).AssertNotFound()
	b.DeleteJSON("/user/authenticators/nothing", map[string]any{}).AssertNotFound()

	refused := loggedOf(t, client, "access_refused")
	if len(refused) != 3 || !sameJSON(client.Context(), text(refused[0].Meta), `{"resource":"authenticator","id":"`+theirs+`"}`) {
		t.Fatalf("%+v", refused)
	}
	if row := rowOf2(t, client, theirs); row.Name != "Authenticator app" {
		t.Fatal("it was renamed")
	}
}

func TestTheLastSecondFactorTakesThePasswordAndItsCodesGoWithIt(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	addRecoverySet(t, client, id, `["`+strings.Repeat("0", 64)+`"]`)
	b := withApp(t, client, app)
	other := browser(client, "Browser 2")
	signIn(other, "taylor@example.test", password).AssertStatus(202)

	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+app, map[string]any{}), "password", "Enter your password to remove your last second factor.")
	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+app, map[string]any{"password": wrong}), "password", "Enter your password to remove your last second factor.")
	// Nothing was removed, nor said to be.
	if types := loggedTypes(t, client); count(types, "authenticator_removed") != 0 || count(types, "factor_failed") != 1 {
		t.Fatalf("%v", types)
	}

	res := b.DeleteJSON("/user/authenticators/"+app, map[string]any{"password": password}).AssertOK()
	if body := res.JSON[map[string]any](); body["status"] != "authenticator-removed" || body["message"] != "Sign-in method removed." || len(body) != 2 {
		t.Fatalf("%v", body)
	}
	if rows := managedRows(t, client, id); len(rows) != 0 {
		t.Fatalf("%+v", rows)
	}
	if removed := loggedOf(t, client, "authenticator_removed"); len(removed) != 1 || *removed[0].Factor != "totp" || *removed[0].Meta != `{"name":"Authenticator app"}` {
		t.Fatalf("%+v", removed)
	}
	signIn(browser(client, "Browser 3"), "taylor@example.test", password).AssertOK()
}

func TestAPasswordTooShortToStandAloneKeepsTheLastSecondFactor(t *testing.T) {
	parallel(t)

	client := managing(t, func(cfg *keyring.Config) { cfg.Passwords.MinWithoutMFA = 40 })
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	b := withApp(t, client, app)

	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+app, map[string]any{"password": password}), "password",
		"Without a second factor your password needs at least 40 characters. Change it first, then remove this.")
	rowOf2(t, client, app)
}

func TestTheOnlyWayToSignInIsKept(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}
	key := newPasskey(t)
	passkey := key.add(t, client, id, nil)
	backdate(t, client, passkey, 8)
	b := browser(client, "Browser 1")
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()

	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+passkey, map[string]any{}), "authenticator",
		"You need to keep at least one way to sign in that meets your account's security requirements.")
	if refused := loggedOf(t, client, "authenticator_removal_refused"); len(refused) != 1 || *refused[0].Meta != `{"name":"Passkey","reason":"last_factor"}` {
		t.Fatalf("%+v", refused)
	}
}

func TestRemovingOneAsksThePolicyAboutTheUserAsTheLockFindsThem(t *testing.T) {
	k := quick(managingAuthenticators, func(cfg *keyring.Config) { cfg.Limits.Forms = 0 }).Require(func(_ context.Context, u *user, _ keyring.Attempt) keyring.Requirement {
		if u.Name == "Locked" {
			return keyring.AAL2.Requirement()
		}

		return keyring.AAL2.Requirement().IfEnrolled()
	})
	client := managingUnder(t, k, nil)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 30)
	b := withApp(t, client, app)
	// The user's policy changes after the request loaded them, as the lock
	// is held: the password alone no longer meets it.
	keyring.OnRemovingForTest(t.Cleanup, func(ctx context.Context) {
		if _, err := db.Table("users").Where("id", "=", id).Update(ctx, db.Values{"name": "Locked"}); err != nil {
			t.Error(err)
		}
	})

	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+app, map[string]any{"password": password}), "authenticator",
		"You need to keep at least one way to sign in that meets your account's security requirements.")
	rowOf2(t, client, app)
}

func TestAnUnconfirmedOneIsTheUsersToRename(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	unconfirmed := addAuthenticator(t, client, id, db.Values{"factor": "totp", "name": "Unconfirmed", "confirmed_at": nil})
	b := withPassword(t, client)

	b.PatchJSON("/user/authenticators/"+unconfirmed, map[string]any{"name": "Renamed"}).AssertOK().AssertJSONPath("authenticator.name", "Renamed")
	names, err := db.Table("keyring_authenticators").Where("id", "=", unconfirmed).Pluck[string](client.Context(), "name")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, []string{"Renamed"}) {
		t.Errorf("it's named %v", names)
	}
}

func TestAnUnconfirmedOneIsTheUsersToRemoveToo(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	unconfirmed := addAuthenticator(t, client, id, db.Values{"factor": "totp", "name": "Unconfirmed", "confirmed_at": nil})
	b := withPassword(t, client)

	b.DeleteJSON("/user/authenticators/"+unconfirmed, map[string]any{}).AssertOK()
	if left := factorsOf(t, client, id); len(left) != 0 {
		t.Errorf("the user has %v left", left)
	}
	if removed := loggedOf(t, client, "authenticator_removed"); len(removed) != 1 {
		t.Errorf("the log has %d removals", len(removed))
	}
}

func TestRemovingWithSignOutOthersEndsTheOtherSessions(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	other := addApp(t, client, id, otherSecret, "sha1")
	elsewhere := withApp(t, client, app)
	b := withApp(t, client, app)

	b.DeleteJSON("/user/authenticators/"+other, map[string]any{"sign_out_others": true}).AssertOK()
	if signedIn(t, elsewhere) {
		t.Fatal("the other session is still signed in")
	}
	if !signedIn(t, b) {
		t.Fatal("this session was signed out")
	}
	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+app, map[string]any{"sign_out_others": "maybe"}), "sign_out_others", "The sign out others field must be true or false.")
}

func TestANewMethodFreezesTheEstablishedOnesButCanItselfGo(t *testing.T) {
	parallel(t)

	client := managing(t)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	set := addRecoverySet(t, client, id, `["`+strings.Repeat("0", 64)+`"]`)
	backdate(t, client, set, 8)
	b := withApp(t, client, app)

	options := creationOptions(t, b, map[string]any{})
	key := newPasskey(t)
	added := b.PostJSON("/user/authenticators/passkey/confirm", map[string]any{"credential": key.attest(t, options, key.origin)}).AssertOK().
		JSON[map[string]any]()["authenticator"].(map[string]any)["id"].(string)

	until := client.Now().UTC().Add(7 * 24 * time.Hour).Format("2006-01-02T15:04:05+00:00")
	message := "A sign-in method was added recently. To keep your account safe, your other sign-in methods and your recovery codes can't be removed, replaced or renamed for another 1 week. The new one can still be removed."
	res := b.DeleteJSON("/user/authenticators/"+app, map[string]any{"password": password}).AssertUnprocessable()
	if body, _ := json.Marshal(res.JSON[map[string]any]()); string(body) != `{"errors":{"authenticator":["`+message+`"]},"frozen":{"reason":"new-authenticator","skip":[],"until":"`+until+`"},"message":"`+message+`"}` {
		t.Fatalf("%s", body)
	}
	b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": "Not yours"}).AssertUnprocessable().AssertJSONPath("frozen.reason", "new-authenticator")
	// Choosing the default always works, and so does a name it has.
	b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": "Authenticator app", "default": true}).AssertOK()
	// New recovery codes would replace a set the account counts on.
	b.PostJSON("/user/authenticators/recovery", map[string]any{}).AssertUnprocessable().AssertJSONPath("frozen.reason", "new-authenticator")

	if refused := loggedOf(t, client, "authenticator_removal_refused"); len(refused) != 1 || *refused[0].Meta != `{"name":"Authenticator app","reason":"frozen"}` {
		t.Fatalf("%+v", refused)
	}
	if refused := loggedOf(t, client, "enrollment_refused"); len(refused) != 1 || *refused[0].Meta != `{"reason":"frozen"}` {
		t.Fatalf("%+v", refused)
	}

	// The new one can always go, and taking it doesn't freeze anything.
	b.DeleteJSON("/user/authenticators/"+added, map[string]any{}).AssertOK()
	changed, _ := db.Table("keyring_sign_in_changes").Count(client.Context())
	if changed != 0 {
		t.Fatal("removing a new method froze the account")
	}
	b.DeleteJSON("/user/authenticators/"+app, map[string]any{"password": password}).AssertOK()
}

func TestRemovingAnEstablishedMethodFreezesTheRest(t *testing.T) {
	parallel(t)

	client := managing(t)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	other := addApp(t, client, id, otherSecret, "sha1")
	backdate(t, client, other, 8)
	b := withApp(t, client, app)

	b.DeleteJSON("/user/authenticators/"+other, map[string]any{}).AssertOK()
	b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": "Renamed"}).AssertUnprocessable().
		AssertJSONPath("frozen.reason", "recent-change").
		AssertJSONPath("message", "A sign-in method or your recovery codes were removed or replaced recently. To keep your account safe, your other sign-in methods and recovery codes can't be removed, replaced or renamed for another 1 week.")

	client.Travel(7*24*time.Hour + time.Second)
	b = withApp(t, client, app)
	b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": "Renamed"}).AssertOK()
}

func TestAnEstablishedPasskeyProvesOneChange(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	key := newPasskey(t)
	passkey := key.add(t, client, id, nil)
	backdate(t, client, passkey, 8)
	b := browser(client, "Browser 1")
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()

	// A second app, added now: the account is frozen.
	secret := beganApp(t, b, map[string]any{})
	second := b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK().
		JSON[map[string]any]()["authenticator"].(map[string]any)["id"].(string)
	if meta := rowOf2(t, client, second).Meta; !sameJSON(client.Context(), text(meta), `{"last_timestep":`+itoa(totp.Timestep(client.Now()))+`,"algorithm":"sha1","added_without_password":true}`) {
		t.Fatalf("%s", *meta)
	}

	b.DeleteJSON("/user/authenticators/"+app, map[string]any{}).AssertUnprocessable().AssertJSONPath("frozen.skip.0", "passkey")

	proofOptions := func(body map[string]any) map[string]any {
		return b.PostJSON("/user/authenticators/passkey/proof-options", body).AssertOK().JSON[map[string]any]()["options"].(map[string]any)
	}

	// Options for another change don't prove this one, and are spent.
	other := proofOptions(map[string]any{"action": "remove", "target": second})
	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+app, map[string]any{"proof": map[string]any{"factor": "passkey", "credential": key.assert(t, other)}}), "proof", "That didn't prove it's you. Try again.")

	options := proofOptions(map[string]any{"action": "remove", "target": app})
	allowed, _ := options["allowCredentials"].([]any)
	if len(allowed) != 1 || allowed[0].(map[string]any)["id"] != key.credentialID() {
		t.Fatalf("%v", options)
	}
	proof := map[string]any{"factor": "passkey", "credential": key.assert(t, options)}
	b.DeleteJSON("/user/authenticators/"+app, map[string]any{"proof": proof}).AssertOK()

	// It proved that change once: the answer again finds its options gone.
	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+second, map[string]any{"proof": proof}), "proof", "That didn't prove it's you. Try again.")
	// And the removal froze the account again.
	changed, _ := db.Table("keyring_sign_in_changes").WhereNotNull("changed_at").Count(client.Context())
	if changed != 1 {
		t.Fatalf("%d", changed)
	}
}

func TestARenameIsProvedForTheNameItGives(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	key := newPasskey(t)
	backdate(t, client, key.add(t, client, id, nil), 8)
	addApp(t, client, id, otherSecret, "sha1")
	b := browser(client, "Browser 1")
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()

	options := b.PostJSON("/user/authenticators/passkey/proof-options", map[string]any{"action": "rename", "target": app, "name": "Old phone"}).AssertOK().
		JSON[map[string]any]()["options"].(map[string]any)
	assertErrorOn(t, b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": "Something else", "proof": map[string]any{"factor": "passkey", "credential": key.assert(t, options)}}), "proof", "That didn't prove it's you. Try again.")

	options = b.PostJSON("/user/authenticators/passkey/proof-options", map[string]any{"action": "rename", "target": app, "name": "Old phone"}).AssertOK().
		JSON[map[string]any]()["options"].(map[string]any)
	b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": "Old phone", "proof": map[string]any{"factor": "passkey", "credential": key.assert(t, options)}}).AssertOK()
}

func TestAnAppProvesAChangeOnlyWhereTheApplicationSays(t *testing.T) {
	parallel(t)

	for _, skip := range []bool{false, true} {
		// One application at a time: each test's database is a
		// transaction of its own.
		t.Run(strconv.FormatBool(skip), func(t *testing.T) {
			client := managing(t, func(cfg *keyring.Config) { cfg.SkipFreezeWithTotp = skip })
			id := createUser(t, client, "taylor@example.test")
			app := addAppAgo(t, client, id, 8)
			// A second app, added now: the account is frozen.
			addApp(t, client, id, otherSecret, "sha1")
			b := withApp(t, client, app)
			client.Travel(31 * time.Second)

			res := b.DeleteJSON("/user/authenticators/"+app, map[string]any{"proof": map[string]any{"factor": "totp", "code": codeFor(t, client, appSecret, 0)}})
			if skip {
				res.AssertOK()
			} else {
				assertErrorOn(t, res, "proof", "Only a sign-in method you've had for a while, since before you signed in, can do this now.")
			}
		})
	}
}

func TestProofOptionsAreRefusedWhatTheyCantBe(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	b := withApp(t, client, app)

	assertErrorOn(t, b.PostJSON("/user/authenticators/passkey/proof-options", map[string]any{"action": "replace", "target": "recovery"}), "proof", "Only a sign-in method you've had for a while, since before you signed in, can do this now.")
	assertErrorOn(t, b.PostJSON("/user/authenticators/passkey/proof-options", map[string]any{"action": "rename", "target": "x"}), "name", "The name field is required when action is rename.")
	assertErrorOn(t, b.PostJSON("/user/authenticators/passkey/proof-options", map[string]any{"action": "remove", "target": "x", "name": "y"}), "name", "The name field is prohibited unless action is in rename.")
	assertErrorOn(t, b.PostJSON("/user/authenticators/passkey/proof-options", map[string]any{"action": "steal", "target": "x"}), "action", "The selected action is invalid.")
	assertErrorOn(t, b.PostJSON("/user/authenticators/passkey/proof-options", map[string]any{"action": "remove"}), "target", "The target field is required.")
	b.PostJSON("/user/authenticators/nothing/proof-options", map[string]any{"action": "remove", "target": "x"}).AssertNotFound()
	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+app, map[string]any{"proof": "yes"}), "proof", "The proof field must be an array.")
	missing := b.DeleteJSON("/user/authenticators/"+app, map[string]any{"proof": map[string]any{}}).AssertUnprocessable()
	if errs := missing.JSON[struct {
		Errors map[string][]string `json:"errors"`
	}]().Errors; !slices.Equal(errs["proof.factor"], []string{"The proof.factor field is required."}) {
		t.Fatalf("%v", errs)
	}
}

func TestSignInMethodsListsWhatAPageShows(t *testing.T) {
	parallel(t)

	client := managing(t)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	set := addRecoverySet(t, client, id, `["`+strings.Repeat("0", 64)+`"]`)
	b := withApp(t, client, app)

	now := client.Now().UTC().Format("2006-01-02T15:04:05+00:00")
	until := client.Now().UTC().Add(7 * 24 * time.Hour).Format("2006-01-02T15:04:05+00:00")
	got, _ := json.Marshal(b.GetJSON("/methods").AssertOK().JSON[map[string]any]())
	want := `{"authenticators":[{"createdAt":"` + now + `","factor":"totp","frozen":false,"id":"` + app + `","isDefault":false,"lastUsedAt":null,"name":"Authenticator app"},` +
		`{"createdAt":"` + now + `","factor":"recovery","frozen":false,"id":"` + set + `","isDefault":false,"lastUsedAt":null,"name":"Recovery codes","remaining":1,"replace":false}],` +
		`"enrollable":["passkey","totp","recovery"],"frozen":{"message":"A sign-in method was added recently. To keep your account safe, your other sign-in methods and your recovery codes can't be removed, replaced or renamed for another 1 week. The new one can still be removed.","reason":"new-authenticator","until":"` + until + `"},` +
		`"hasSecondFactor":true,"passwordToAdd":["passkey","totp"]}`
	if string(got) != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestConfirmHandsBackWhereTheUserWasGoingOnceTheAccountMeetsWhatSentThem(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	owner := `{"type":"` + keyring.From[user](client.Context()).Config().SessionUserType + `","id":"` + itoa(id) + `"}`
	now := itoa(client.Now().Unix())
	b.PostJSON("/save-enrollment-detour?detour="+urlQuery(`{"url":"http://example.com/billing","user":`+owner+`,"at":`+now+`,"requirement":`+aal2JSON+`}`), map[string]any{}).AssertNoContent()

	secret := beganApp(t, b, map[string]any{"password": password})
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK().
		AssertJSONPath("continue", "http://example.com/billing")
}

// aal2JSON is the PHP package's Requirement::aal2()->toArray().
const aal2JSON = `{"factors":2,"steps":0,"categories":["possession"],"phishing_resistant":false,"device_bound":false,"attested_key":false,"if_enrolled":false,"no_downgrade":false,"downgrade_exceptions":[],"phishing_resistance_exceptions":[],"accepts_recovery_codes":true,"fresh":false}`

func TestAPageSavedForAKeyStaysSavedWhileOnlyAnAppIsAdded(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	owner := `{"type":"` + keyring.From[user](client.Context()).Config().SessionUserType + `","id":"` + itoa(id) + `"}`
	keys := strings.Replace(aal2JSON, `"phishing_resistant":false`, `"phishing_resistant":true`, 1)
	b.PostJSON("/save-enrollment-detour?detour="+urlQuery(`{"url":"http://example.com/keys","user":`+owner+`,"at":`+itoa(client.Now().Unix())+`,"requirement":`+keys+`}`), map[string]any{}).AssertNoContent()

	secret := beganApp(t, b, map[string]any{"password": password})
	res := b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK()
	if _, has := res.JSON[map[string]any]()["continue"]; has {
		t.Fatal("the page came back before the account could meet it")
	}

	options := creationOptions(t, b, map[string]any{"password": password})
	key := newPasskey(t)
	b.PostJSON("/user/authenticators/passkey/confirm", map[string]any{"credential": key.attest(t, options, key.origin)}).AssertOK().
		AssertJSONPath("continue", "http://example.com/keys")
}

func TestSettingsManagingNeedsAreCheckedAtBoot(t *testing.T) {
	parallel(t)

	for name, configure := range map[string]func(cfg *keyring.Config){
		"EnrollmentsFor":        func(cfg *keyring.Config) { cfg.Features.ManageAuthenticators, cfg.EnrollmentsFor = true, 0 },
		"Factors.TotpAlgorithm": func(cfg *keyring.Config) { cfg.Factors.TotpAlgorithm = "md5" },
		"Features.Registration": func(cfg *keyring.Config) {
			cfg.Features.ManageAuthenticators, cfg.Features.Registration, cfg.Registration.RevealTaken = true, true, true
		},
	} {
		k := keyring.New[user](configure)
		if name == "Features.Registration" {
			k.CreateUsersWith(registrar{})
		}
		if err := bootError(t, k, nil); err == nil || !strings.Contains(err.Error(), strings.Split(name, ".")[0]) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestATotpAddedWithAnotherDigestKeepsIt(t *testing.T) {
	parallel(t)

	client := managing(t, func(cfg *keyring.Config) {
		cfg.Factors.TotpAlgorithm = totp.SHA256
		cfg.Factors.TotpIssuer = "Acme & Co"
	})
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	res := b.PostJSON("/user/authenticators/totp", map[string]any{"password": password}).AssertOK()
	enrollment := res.JSON[map[string]any]()["enrollment"].(map[string]any)
	secret := enrollment["secret"].(string)
	if enrollment["algorithm"] != "SHA256" || !strings.HasPrefix(enrollment["url"].(string), "otpauth://totp/Acme%20%26%20Co:taylor%40example.test?") || !strings.HasSuffix(enrollment["url"].(string), "&issuer=Acme%20%26%20Co&algorithm=SHA256&digits=6&period=30") {
		t.Fatalf("%v", enrollment)
	}

	key, _ := totp.Key(secret)
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": totp.Code(key, totp.SHA256, totp.Timestep(client.Now()))}).AssertOK()
	if meta := rowOf(t, client, id, "totp").Meta; !strings.Contains(text(meta), `"algorithm":"sha256"`) {
		t.Fatalf("%s", *meta)
	}
}

// urlQuery is text as a query string's value.
func urlQuery(value string) string {
	return url.QueryEscape(value)
}

func TestConfirmingCountsAgainstTheFormsLimit(t *testing.T) {
	parallel(t)

	client := managing(t, func(cfg *keyring.Config) { cfg.Limits.Forms = 2 })
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	b.PostJSON("/user/authenticators/totp", map[string]any{"password": password}).AssertOK()
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": "000000"}).AssertUnprocessable()
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": "000000"}).AssertUnprocessable()
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": "000000"}).AssertStatus(429)
	if limited := loggedOf(t, client, "rate_limited"); len(limited) != 1 {
		t.Fatalf("%+v", limited)
	}
}

func TestASessionEndedMeanwhileAddsNothing(t *testing.T) {
	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password})

	keyring.OnAddingForTest(t.Cleanup, func(ctx context.Context) {
		if _, err := db.Table("keyring_sessions").Update(ctx, db.Values{"revoked_at": date.Now(ctx).Unix()}); err != nil {
			t.Error(err)
		}
	})
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertUnauthorized()
	if rows := managedRows(t, client, id); len(rows) != 0 {
		t.Fatalf("%+v", rows)
	}
}

func TestAListenerThatFailsAfterTheSaveStillMovesTheSessionOn(t *testing.T) {
	parallel(t)

	client := managingWith(t, []laraveltest.Option{laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.ListenAtDispatch(func(context.Context, keyring.AuthenticatorAdded[user]) error {
			return errors.New("the listener failed")
		}))
	})})
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password})
	before := sessionRows(t, client)

	res := b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertStatus(500)
	if res.Cookie(sessionCookie(client)) == nil {
		t.Fatal("the session kept its ID")
	}
	if rows := sessionRows(t, client); len(rows) != len(before)+1 {
		t.Fatalf("%+v", rows)
	}
	rowOf(t, client, id, "totp")
	// The enrollment is spent.
	assertErrorOn(t, b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 1)}), "code", "Setting this up took too long. Please start again.")
}

func TestAUniqueViolationInAListenerAfterTheSaveStillMovesTheSessionOn(t *testing.T) {
	parallel(t)

	client := managingWith(t, []laraveltest.Option{laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.ListenAtDispatch(func(ctx context.Context, e keyring.AuthenticatorAdded[user]) error {
			return db.Table("users").Insert(ctx, db.Values{
				"name":     "Duplicate",
				"email":    "taylor@example.test",
				"password": "secret",
			})
		}))
	})})
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password})
	before := sessionRows(t, client)

	res := b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertStatus(500)
	if res.Cookie(sessionCookie(client)) == nil {
		t.Fatal("the session kept its ID")
	}
	if rows := sessionRows(t, client); len(rows) != len(before)+1 {
		t.Fatalf("%+v", rows)
	}
	rowOf(t, client, id, "totp")
}

func TestTheEmailsAboutANewMethodLinkToTheApplicationsPageForThem(t *testing.T) {
	parallel(t)

	client := managing(t, func(cfg *keyring.Config) { cfg.AuthenticatorsURL = "/settings/security" })
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password, "name": "Phone"})
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK()

	found := 0
	for _, email := range queuedTo(fake, "taylor@example.test") {
		if email.Subject == "A sign-in method was added" || email.Subject == "New recovery codes were made for your account" {
			found++
			if !strings.Contains(email.Text, "Review your sign-in methods: "+appURL(client)+"/settings/security") {
				t.Errorf("%s", email.Text)
			}
		}
		if email.Subject == "A sign-in method was added" && !strings.HasPrefix(email.Text, `"Phone" was added as a way to sign in to your account.`) {
			t.Errorf("%s", email.Text)
		}
	}
	if found != 2 {
		t.Fatalf("%d emails", found)
	}
}

func TestASignInForgetsTheProofsAskedFor(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	key := newPasskey(t)
	backdate(t, client, key.add(t, client, id, nil), 8)
	addApp(t, client, id, otherSecret, "sha1")
	b := browser(client, "Browser 1")
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()

	b.PostJSON("/user/authenticators/passkey/proof-options", map[string]any{"action": "remove", "target": app}).AssertOK()
	b.PostJSON("/user/authenticators/totp", map[string]any{}).AssertOK()
	b.GetJSON("/session-has?key=keyring.freeze_skip.passkey").AssertJSONPath("has", true)
	b.GetJSON("/session-has?key=keyring.enrollment.totp").AssertJSONPath("has", true)

	// Signed in again on the same browser.
	b.PostJSON("/sign-in-at-aal2?totp="+app, map[string]any{}).AssertNoContent()
	b.GetJSON("/session-has?key=keyring.freeze_skip").AssertJSONPath("has", false)
	b.GetJSON("/session-has?key=keyring.enrollment").AssertJSONPath("has", false)
}

func TestPasskeysTurnedOffCantBeAdded(t *testing.T) {
	parallel(t)

	client := managing(t, func(cfg *keyring.Config) { cfg.Factors.Passkeys = false })
	createUser(t, client, "taylor@example.test")
	withPassword(t, client).PostJSON("/user/authenticators/passkey", map[string]any{"password": password}).AssertNotFound()
}
