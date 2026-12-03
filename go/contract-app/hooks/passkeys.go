package hooks

import (
	"encoding/base64"
	"net/http"
	"regexp"

	"go.laravel.com/db"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"
	"github.com/keyringphp/keyring/go/keyring/webauthn"

	"app/models"
)

// credentialIDPattern and coordinatePattern are the PHP app's rules for the
// passkey hook's credential ID and the key's coordinates: base64url, 16 to
// 512 characters, and 43 (32 bytes).
var (
	credentialIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,512}$`)
	coordinatePattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// AddPasskey answers POST /_keyring-test/passkeys: a passkey whose private
// key the test holds, registered without an enrollment, from its credential
// ID and its P-256 public key as a JWK, as the PHP app's hook adds one:
// stored as the PHP package stores one added with none attestation, its
// record web-auth/webauthn-lib's (keyring.PasskeyRecord), user-verified,
// not backed up, a count of zero, reached over internal. The answer is the
// user handle the key sends back when it signs.
func AddPasskey(r *web.Request) *web.Response {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	credentialID, x, y, invalid := passkeyInput(input)
	if invalid != nil {
		return web.Fail(invalid)
	}
	owned, err := r.Validate[Owned]()
	if err != nil {
		return web.Fail(err)
	}

	user, res := owner(r, *owned.Email)
	if res != nil {
		return res
	}

	k := keyring.From[models.User](r)
	handle, err := k.UserHandle(r, user)
	if err != nil {
		return web.Fail(err)
	}
	rawID, err := base64.RawURLEncoding.DecodeString(credentialID)
	if err != nil {
		return web.Fail(err)
	}
	record, err := keyring.PasskeyRecord{
		CredentialID: rawID,
		PublicKey:    webauthn.ES256Key(x, y),
		UserHandle:   handle,
		Transports:   []string{"internal"},
		UserVerified: true,
	}.JSON()
	if err != nil {
		return web.Fail(err)
	}

	err = add(r, user, owned.AddedDaysAgo, db.Values{
		"factor":        "passkey",
		"name":          "Passkey",
		"credential_id": credentialID,
		"public_key":    record,
		"sign_count":    0,
		"aaguid":        "00000000-0000-0000-0000-000000000000",
		"transports":    `["internal"]`,
		"meta":          `{"user_verified":true,"backup_eligible":false,"backed_up":false}`,
	})
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"userHandle": webauthn.Encode(handle)}).WithStatus(http.StatusCreated)
}

// passkeyInput is the passkey hook's credential ID and the key's
// coordinates, as the PHP app's rules take them, or a 422 naming each
// field that's wrong.
func passkeyInput(input map[string]any) (string, []byte, []byte, error) {
	var errs validation.Errors
	refuse := func(field, message string) {
		errs = append(errs, validation.FieldError{Field: field, Messages: []string{message}})
	}

	credentialID, _ := input["credentialId"].(string)
	if !credentialIDPattern.MatchString(credentialID) {
		refuse("credentialId", "The credential id field must be base64url, 16 to 512 characters.")
	}

	key, _ := input["publicKey"].(map[string]any)
	if kty, _ := key["kty"].(string); kty != "EC" {
		refuse("publicKey.kty", "The public key must be an EC key.")
	}
	if crv, _ := key["crv"].(string); crv != "P-256" {
		refuse("publicKey.crv", "The public key must be on P-256.")
	}
	coordinate := func(name string) []byte {
		value, _ := key[name].(string)
		decoded, err := base64.RawURLEncoding.DecodeString(value)
		if !coordinatePattern.MatchString(value) || err != nil {
			refuse("publicKey."+name, "The "+name+" coordinate must be 43 base64url characters.")

			return nil
		}

		return decoded
	}
	x, y := coordinate("x"), coordinate("y")

	if errs != nil {
		return "", nil, nil, &web.InputError{Fields: errs}
	}

	return credentialID, x, y, nil
}
