package keyringtest_test

import (
	"slices"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"github.com/keyringphp/keyring/go/keyring"
	"github.com/keyringphp/keyring/go/keyring/keyringtest"
)

// The virtual authenticator: real WebAuthn answers to Keyring's options,
// as the PHP package's VirtualAuthenticator and the Rust crate's
// testing_virtual.rs.

// enrolling is an application that manages sign-in methods with passkeys
// on, and a browser signed in to it with the password.
func enrolling(t *testing.T, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *keyringtest.Keyring[user], *laraveltest.Client, *user) {
	t.Helper()

	client := newApp(t, keyring.New[user](append([]func(cfg *keyring.Config){passkeysOn, func(cfg *keyring.Config) {
		cfg.Features.ManageAuthenticators = true
	}}, configure...)...))
	kt := keyringtest.New[user](t, client)
	taylor := createUser(t, client, email)
	b := browser(client)
	signIn(b, email, password).AssertOK()

	return client, kt, b, taylor
}

// register adds the key through Keyring's routes, and answers the
// confirm's status.
func register(t *testing.T, b *laraveltest.Client, key *keyringtest.VirtualAuthenticator) int {
	t.Helper()

	options := b.PostJSON("/user/authenticators/passkey", map[string]any{"password": password}).AssertOK().JSON[struct {
		Enrollment struct {
			Options map[string]any `json:"options"`
		} `json:"enrollment"`
	}]().Enrollment.Options

	return b.PostJSON("/user/authenticators/passkey/confirm", map[string]any{"credential": key.Register(t, options), "name": "Laptop"}).Status
}

// signInWith signs in a new browser with the key alone.
func signInWith(t *testing.T, client *laraveltest.Client, key *keyringtest.VirtualAuthenticator) (*laraveltest.Client, int) {
	t.Helper()

	b := browser(client)
	options := b.GetJSON("/login/passkey/options").AssertOK().JSON[map[string]map[string]any]()["options"]

	return b, b.PostJSON("/login/passkey", map[string]any{"credential": key.Assert(t, options)}).Status
}

// loggedTypes are the security log's entry types, oldest first.
func loggedTypes(t *testing.T, client *laraveltest.Client) []string {
	t.Helper()

	types, err := db.Table("keyring_events").OrderBy("id").Pluck[string](client.Context(), "type")
	if err != nil {
		t.Fatal(err)
	}

	return types
}

func TestAVirtualPasskeyRegistersAndSignsIn(t *testing.T) {
	client, _, b, _ := enrolling(t)
	key := keyringtest.NewVirtualAuthenticator()

	if status := register(t, b, key); status != 200 {
		t.Fatalf("registering answered %d", status)
	}
	other, status := signInWith(t, client, key)
	if status != 200 || !signedIn(t, other) {
		t.Errorf("signing in with the key answered %d", status)
	}
}

func TestAnEdDSAKeyRegistersAndSignsInWhileEdDSAIsTaken(t *testing.T) {
	client, _, b, _ := enrolling(t)
	key := keyringtest.NewEdDSAVirtualAuthenticator()

	if status := register(t, b, key); status != 200 {
		t.Fatalf("registering answered %d", status)
	}
	if _, status := signInWith(t, client, key); status != 200 {
		t.Errorf("signing in with the key answered %d", status)
	}
}

func TestAnEdDSAKeyIsRefusedWhereOnlyES256IsTaken(t *testing.T) {
	_, _, b, _ := enrolling(t, func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = []string{"ES256"} })

	if status := register(t, b, keyringtest.NewEdDSAVirtualAuthenticator()); status != 422 {
		t.Errorf("registering an EdDSA key where only ES256 is taken answered %d", status)
	}
}

func TestAnRSAKeyIsRefusedUnlessRS256IsListed(t *testing.T) {
	_, _, b, _ := enrolling(t)

	if status := register(t, b, keyringtest.NewRSAVirtualAuthenticator(0)); status != 422 {
		t.Errorf("registering an RSA key answered %d", status)
	}
}

func TestAnRSAKeyRegistersAndSignsInWhereRS256IsListed(t *testing.T) {
	client, _, b, _ := enrolling(t, func(cfg *keyring.Config) { cfg.WebAuthn.Algorithms = []string{"ES256", "RS256"} })
	key := keyringtest.NewRSAVirtualAuthenticator(2048)

	if status := register(t, b, key); status != 200 {
		t.Fatalf("registering answered %d", status)
	}
	if _, status := signInWith(t, client, key); status != 200 {
		t.Errorf("signing in with the key answered %d", status)
	}
}

func TestAnAnswerFromAnotherOriginIsRefused(t *testing.T) {
	client, _, b, _ := enrolling(t)
	key := keyringtest.NewVirtualAuthenticator()
	if status := register(t, b, key); status != 200 {
		t.Fatalf("registering answered %d", status)
	}

	key.Origin = "https://elsewhere.test"
	if _, status := signInWith(t, client, key); status != 422 {
		t.Errorf("an answer from another origin answered %d", status)
	}
}

func TestARewoundCounterLooksLikeAClonedKey(t *testing.T) {
	client, kt, _, taylor := enrolling(t)
	key := keyringtest.NewVirtualAuthenticator()
	key.AddTo(kt, taylor)
	if _, status := signInWith(t, client, key); status != 200 {
		t.Fatalf("signing in answered %d", status)
	}

	key.RewindCounter()
	if _, status := signInWith(t, client, key); status != 422 {
		t.Errorf("a rewound count answered %d", status)
	}
	if types := loggedTypes(t, client); !slices.Contains(types, "clone_suspected") {
		t.Errorf("the log has %v, want a suspected clone", types)
	}
}

func TestASyncedPasskeyThatDoesntCountSignsInAgain(t *testing.T) {
	client, kt, _, taylor := enrolling(t)
	key := keyringtest.NewVirtualAuthenticator()
	key.Synced, key.Counts = true, false
	key.AddTo(kt, taylor)

	for range 2 {
		if _, status := signInWith(t, client, key); status != 200 {
			t.Errorf("signing in with a synced key answered %d", status)
		}
	}
	if types := loggedTypes(t, client); slices.Contains(types, "clone_suspected") {
		t.Errorf("the log has %v, want no suspected clone", types)
	}
}

func TestAKeyAddedDirectlySignsIn(t *testing.T) {
	client := newApp(t, keyring.New[user](passkeysOn))
	kt := keyringtest.New[user](t, client)
	key := keyringtest.NewVirtualAuthenticator()
	taylor := createUser(t, client, email)
	added := key.AddTo(kt, taylor)

	b, status := signInWith(t, client, key)
	if status != 200 || !signedIn(t, b) {
		t.Errorf("signing in answered %d", status)
	}
	if found := kt.Authenticator(added.ID); found.Factor != "passkey" || found.UserID != taylor.ID {
		t.Errorf("found %+v", found)
	}
}

func TestAKeyAddedDirectlyAnswersFromTheApplicationsFirstOrigin(t *testing.T) {
	client := newApp(t, keyring.New[user](passkeysOn, func(cfg *keyring.Config) {
		cfg.WebAuthn.Origins = []string{"http://LOCALHOST:5173", "http://localhost:8000"}
	}))
	kt := keyringtest.New[user](t, client)
	key := keyringtest.NewVirtualAuthenticator()
	key.AddTo(kt, createUser(t, client, email))

	if b, status := signInWith(t, client, key); status != 200 || !signedIn(t, b) {
		t.Errorf("signing in answered %d", status)
	}

	// Where it says it is, when it's told.
	key.Origin = "https://elsewhere.test"
	if _, status := signInWith(t, client, key); status != 422 {
		t.Errorf("signing in from another origin answered %d", status)
	}
}
