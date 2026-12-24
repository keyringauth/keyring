package keyringtest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"strings"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/str"

	"keyringauth.com/go/totp"
)

// Authenticators is a keyring_authenticators row to add for a user with
// [Keyring.Add], as the PHP package's AuthenticatorFactory and the Rust
// crate's, stored as Keyring stores each factor:
//
//	app := kt.Add(&user, keyringtest.TOTP())
//	codes := kt.Add(&user, keyringtest.RecoveryCodes().Default())
//
// A key made here ([Passkey], [SecurityKey]) has no real public key, so it
// only verifies through [Keyring.Fake]. For real WebAuthn answers, add a
// [VirtualAuthenticator] with [VirtualAuthenticator.AddTo] or
// [VirtualAuthenticator.AddToAs], or enroll one through Keyring's routes.
//
// One made without [Authenticators.Established] was added just now, so it
// isn't established: the account's other sign-in methods stay frozen while
// it's there.
type Authenticators struct {
	factor       string
	name         string
	secret       string
	newTotp      bool
	recovery     bool
	credentialID *string
	publicKey    *string
	aaguid       *string
	attestation  *string
	transports   any
	meta         map[string]any
	isDefault    bool
	established  bool
	unconfirmed  bool
}

// TOTP is an authenticator app with a new random secret, making codes with
// SHA-1.
func TOTP() Authenticators {
	return Authenticators{factor: "totp", name: "Authenticator app", newTotp: true, meta: map[string]any{"algorithm": string(totp.SHA1)}}
}

// TOTPWithSecret is an authenticator app with this base32 secret, making
// codes with SHA-1.
func TOTPWithSecret(secret string) Authenticators {
	a := TOTP()
	a.newTotp, a.secret = false, secret

	return a
}

// Algorithm is the digest an authenticator app's codes use: SHA-1 (as it
// starts), SHA-256 or SHA-512. The rest of its meta stays as it was.
func (a Authenticators) Algorithm(algorithm totp.Algorithm) Authenticators {
	meta := maps.Clone(a.meta)
	if meta == nil {
		meta = map[string]any{}
	}
	meta["algorithm"] = string(algorithm)
	a.meta = meta

	return a
}

// RecoveryCodes is a new set of recovery codes, made by Keyring as a user's
// are: the [Authenticator] [Keyring.Add] returns holds them.
func RecoveryCodes() Authenticators {
	return Authenticators{factor: "recovery", name: "Recovery codes", recovery: true}
}

// EmailCode is codes sent to the account's address, for an application
// whose [keyring.Config.Factors] has EmailCodes.
func EmailCode() Authenticators {
	return Authenticators{factor: "email-code", name: "Email"}
}

// Passkey is a passkey that verifies the user, synced unless synced is
// false: one that isn't synced is device bound. It has no real public key,
// so it only verifies through [Keyring.Fake].
func Passkey(synced bool) Authenticators {
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	credentialID := base64.RawURLEncoding.EncodeToString(id)
	publicKey := "{}"

	return Authenticators{
		factor: "passkey", name: "Passkey", credentialID: &credentialID, publicKey: &publicKey,
		transports: []string{"internal"},
		meta:       map[string]any{"user_verified": true, "backup_eligible": synced, "backed_up": synced},
	}
}

// SecurityKey is a device-bound hardware security key, verifying the user or
// not, as the PHP package's AuthenticatorFactory::securityKey(). It has no
// real public key, so it only verifies through [Keyring.Fake]. Chain
// [Authenticators.Attested] to mark it attested for AAL3.
func SecurityKey(userVerified bool) Authenticators {
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	credentialID := base64.RawURLEncoding.EncodeToString(id)
	publicKey := "{}"

	return Authenticators{
		factor: "security-key", name: "Security key", credentialID: &credentialID, publicKey: &publicKey,
		transports: []string{"usb"},
		meta:       map[string]any{"user_verified": userVerified, "backup_eligible": false, "backed_up": false},
	}
}

// Attested marks a WebAuthn key as enrolled with a verified attestation: its
// model AAGUID (empty for all zeros) and attestation type ("basic" when
// omitted), as the PHP package's AuthenticatorFactory::attested().
func (a Authenticators) Attested(aaguid string, kind ...string) Authenticators {
	if aaguid == "" {
		aaguid = "00000000-0000-0000-0000-000000000000"
	}
	attestation := "basic"
	if len(kind) > 0 && kind[0] != "" {
		attestation = kind[0]
	}
	a.aaguid = &aaguid
	a.attestation = &attestation

	return a
}

// ForFactor changes the factor key stored for this authenticator, such as a
// custom WebAuthn key factor configured in WebAuthn.Keys.
func (a Authenticators) ForFactor(factor string) Authenticators {
	a.factor = factor

	return a
}

// SSO is an account at an identity provider, linked for single sign-on:
// the one with this issuer and subject, under the provider named provider
// in [keyring.Config].SSO.Providers, with the address it gave, if any.
// [SSODefault] is the account a plain [FakeIdentityProvider] signs in.
func SSO(provider, subject, issuer, email string) Authenticators {
	sum := sha256.Sum256([]byte(issuer + "\x00" + subject))
	credentialID := "sso:" + hex.EncodeToString(sum[:])
	name := "Single sign-on"
	var address any
	if email != "" {
		name += " (" + email + ")"
		address = email
	}

	return Authenticators{
		factor: "sso", name: name, credentialID: &credentialID,
		meta: map[string]any{"provider": provider, "issuer": issuer, "subject": subject, "email": address},
	}
}

// SSODefault is [SSO] with the PHP factory's defaults, the account a plain
// [NewFakeIdentityProvider] signs in: provider fake, subject 248289761001
// at https://idp.test, for taylor@example.com.
func SSODefault() Authenticators {
	return SSO("fake", defaultSubject, defaultIssuer, defaultEmail)
}

// Named gives it this name, in place of the factor's own.
func (a Authenticators) Named(name string) Authenticators {
	a.name = name

	return a
}

// Default makes it the user's default.
func (a Authenticators) Default() Authenticators {
	a.isDefault = true

	return a
}

// Established makes it a month old, so it counts as established.
func (a Authenticators) Established() Authenticators {
	a.established = true

	return a
}

// Unconfirmed leaves it unconfirmed, so it doesn't count.
func (a Authenticators) Unconfirmed() Authenticators {
	a.unconfirmed = true

	return a
}

// Authenticator is an authenticator row as a test holds it: its ID, factor
// and owner, and what a test needs to use it.
type Authenticator struct {
	// ID is the row's ID.
	ID string
	// Factor is its factor's key, such as totp.
	Factor string
	// UserID is the ID of the user it belongs to.
	UserID int64
	// Secret is an authenticator app's base32 secret, and Algorithm its
	// digest. Empty for any other factor.
	Secret    string
	Algorithm totp.Algorithm
	// Codes are a set of recovery codes made by [RecoveryCodes]: one found
	// with [Keyring.Authenticator] has none, as Keyring keeps only their
	// hashes.
	Codes []string
}

// Add adds the authenticator for user, under
// [keyring.Config].AuthenticatableType, and returns it. It fails the test
// when it can't.
func (k *Keyring[U]) Add(user *U, a Authenticators) Authenticator {
	k.t.Helper()

	ctx := k.client.Context()
	now := date.Now(ctx).UTC().Truncate(time.Second)
	created := now
	if a.established {
		created = now.AddDate(0, -1, 0)
	}

	added := Authenticator{ID: strings.ToLower(str.ULID()), Factor: a.factor, UserID: idOf(user)}
	secret := ""
	switch {
	case a.newTotp:
		secret = totp.NewSecret()
	case a.recovery:
		codes, err := k.k.GenerateRecoveryCodes(ctx)
		if err != nil {
			k.t.Fatal(err)
		}
		secret, added.Codes = codes.Secret, codes.Codes
	default:
		secret = a.secret
	}
	if a.factor == "totp" {
		added.Secret = secret
		added.Algorithm = totp.Algorithm(a.meta["algorithm"].(string))
	}

	row := db.Values{
		"id": added.ID, "authenticatable_type": k.k.Config().AuthenticatableType, "authenticatable_id": added.UserID,
		"factor": a.factor, "name": a.name, "is_default": a.isDefault, "created_at": created, "updated_at": created,
	}
	if !a.unconfirmed {
		row["confirmed_at"] = created
	}
	if secret != "" {
		encrypted, err := crypt.EncryptString(ctx, secret)
		if err != nil {
			k.t.Fatal(err)
		}
		row["secret"] = encrypted
	}
	if a.credentialID != nil {
		row["credential_id"] = *a.credentialID
	}
	if a.publicKey != nil {
		row["public_key"] = *a.publicKey
	}
	if a.aaguid != nil {
		row["aaguid"] = *a.aaguid
	}
	if a.attestation != nil {
		row["attestation"] = *a.attestation
	}
	for column, value := range map[string]any{"transports": a.transports, "meta": a.meta} {
		if value == nil || column == "meta" && len(a.meta) == 0 {
			continue
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			k.t.Fatal(err)
		}
		row[column] = string(encoded)
	}
	if err := db.Table("keyring_authenticators").Insert(ctx, row); err != nil {
		k.t.Fatal(err)
	}

	return added
}

// Authenticator is the authenticator row with this ID, however it was
// added: by [Keyring.Add], or by enrolling through Keyring's routes. It
// fails the test when there's none.
func (k *Keyring[U]) Authenticator(id string) Authenticator {
	k.t.Helper()

	type stored struct {
		ID     string  `db:"id"`
		Factor string  `db:"factor"`
		UserID int64   `db:"authenticatable_id"`
		Secret *string `db:"secret"`
		Meta   *string `db:"meta"`
	}
	ctx := k.client.Context()
	rows, err := db.Table("keyring_authenticators").Select("id", "factor", "authenticatable_id", "secret", "meta").Where("id", "=", id).Get[stored](ctx)
	if err != nil {
		k.t.Fatal(err)
	}
	if len(rows) == 0 {
		k.t.Fatalf("keyringtest: there's no authenticator %q", id)
	}

	row := rows[0]
	found := Authenticator{ID: row.ID, Factor: row.Factor, UserID: row.UserID}
	if row.Factor == "totp" && row.Secret != nil {
		secret, err := crypt.DecryptString(ctx, *row.Secret)
		if err != nil {
			k.t.Fatal(err)
		}
		found.Secret, found.Algorithm = secret, totp.SHA1
		var meta map[string]any
		if row.Meta != nil && json.Unmarshal([]byte(*row.Meta), &meta) == nil {
			if algorithm, ok := totp.ParseAlgorithm(stringOf(meta["algorithm"])); ok {
				found.Algorithm = algorithm
			}
		}
	}

	return found
}

// stringOf is value as a string, or "".
func stringOf(value any) string {
	s, _ := value.(string)

	return s
}
