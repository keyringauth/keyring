package hooks

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/str"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/totp"

	"app/models"
)

// Owned is the body of a hook that gives a user something: the user, by
// their address, and how many days ago they had it, so the account has had
// it long enough for Keyring to count on it.
type Owned struct {
	Email        *string `json:"email"`
	AddedDaysAgo *int    `json:"addedDaysAgo"`
}

// Rules checks the fields a test sends.
func (f *Owned) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required),
		rule.Field(&f.AddedDaysAgo, rule.Min(0), rule.Max(3650)),
	)
}

// AddTotp answers POST /_keyring-test/totp: an authenticator app, set up
// and confirmed, and the secret it makes its codes from, as the PHP app's
// hook adds one. The secret is 32 base32 characters, as Google2FA's
// generateSecretKey(32) makes them (totp.NewSecret), kept encrypted with
// the APP_KEY as the PHP package's encrypted cast keeps it.
func AddTotp(r *web.Request) *web.Response {
	input, err := r.Validate[Owned]()
	if err != nil {
		return web.Fail(err)
	}

	user, res := owner(r, *input.Email)
	if res != nil {
		return res
	}

	secret := totp.NewSecret()
	encrypted, err := crypt.EncryptString(r, secret)
	if err != nil {
		return web.Fail(err)
	}

	err = add(r, user, input.AddedDaysAgo, db.Values{
		"factor": "totp",
		"name":   "Authenticator app",
		"secret": encrypted,
		"meta":   `{"algorithm":"sha1"}`,
	})
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"secret": secret, "algorithm": "SHA1", "digits": 6, "period": 30}).WithStatus(http.StatusCreated)
}

// EmailCode is the body of the email-code hook: Owned, and whether to
// leave the row unconfirmed.
type EmailCode struct {
	Owned
	Unconfirmed *bool `json:"unconfirmed"`
}

// Rules checks the fields a test sends.
func (f *EmailCode) Rules() validation.Rules {
	return f.Owned.Rules()
}

// AddEmailCode answers POST /_keyring-test/email-code: an emailed code as a
// sign-in method, confirmed, as if the user had added it: one row with no
// secret, as the PHP package stores it. With unconfirmed, the row is left
// unconfirmed, as an application's own code might leave one. The answer is
// its ID.
func AddEmailCode(r *web.Request) *web.Response {
	input, err := r.Validate[EmailCode]()
	if err != nil {
		return web.Fail(err)
	}

	user, res := owner(r, *input.Email)
	if res != nil {
		return res
	}

	id := strings.ToLower(str.ULID())
	values := db.Values{"id": id, "factor": "email-code", "name": "Email"}
	if input.Unconfirmed != nil && *input.Unconfirmed {
		values["confirmed_at"] = nil
	}
	err = add(r, user, input.AddedDaysAgo, values)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"id": id}).WithStatus(http.StatusCreated)
}

// AddUnregisteredFactor answers POST /_keyring-test/unregistered-factor: an
// authenticator of a factor this contract app doesn't register ("legacy"), as
// another app sharing the database might store.
func AddUnregisteredFactor(r *web.Request) *web.Response {
	input, err := r.Validate[EmailCode]()
	if err != nil {
		return web.Fail(err)
	}

	user, res := owner(r, *input.Email)
	if res != nil {
		return res
	}

	id := strings.ToLower(str.ULID())
	values := db.Values{
		"id":            id,
		"factor":        "legacy",
		"name":          "Legacy key",
		"credential_id": "legacy-" + id,
	}
	if input.Unconfirmed != nil && *input.Unconfirmed {
		values["confirmed_at"] = nil
	}
	err = add(r, user, input.AddedDaysAgo, values)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"id": id}).WithStatus(http.StatusCreated)
}

// AddRecoveryCodes answers POST /_keyring-test/recovery-codes: a new set
// of recovery codes, as the PHP app's hook adds one, made by Keyring as the
// PHP package's RecoveryCodes::generate() makes them, its secret encrypted
// with the APP_KEY as the PHP package's encrypted cast keeps it. The
// answer is the codes.
func AddRecoveryCodes(r *web.Request) *web.Response {
	input, err := r.Validate[Owned]()
	if err != nil {
		return web.Fail(err)
	}

	user, res := owner(r, *input.Email)
	if res != nil {
		return res
	}

	set, err := keyring.From[models.User](r).GenerateRecoveryCodes(r)
	if err != nil {
		return web.Fail(err)
	}
	encrypted, err := crypt.EncryptString(r, set.Secret)
	if err != nil {
		return web.Fail(err)
	}

	err = add(r, user, input.AddedDaysAgo, db.Values{
		"factor": "recovery",
		"name":   "Recovery codes",
		"secret": encrypted,
	})
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"codes": set.Codes}).WithStatus(http.StatusCreated)
}

// owner finds the user a hook names by their address, or answers with the
// 404 the README asks for.
func owner(r *web.Request, email string) (*models.User, *web.Response) {
	user, err := db.Table("users").Where("email", "=", strings.ToLower(email)).First[models.User](r)
	if _, missing := errors.AsType[*db.NotFoundError](err); missing {
		return nil, web.JSON(map[string]any{"message": "Nobody has that address."}).WithStatus(http.StatusNotFound)
	}
	if err != nil {
		return nil, web.Fail(err)
	}

	return &user, nil
}

// add gives the user an authenticator, confirmed as one set up through the
// usual flow would be, now or addedDaysAgo days ago, as the PHP app's hook
// saves it.
func add(r *web.Request, user *models.User, addedDaysAgo *int, attributes db.Values) error {
	days := 0
	if addedDaysAgo != nil {
		days = *addedDaysAgo
	}
	// Whole seconds, as the PHP app writes them.
	at := date.Now(r).UTC().Truncate(time.Second).AddDate(0, 0, -days)

	row := db.Values{
		"id":                   strings.ToLower(str.ULID()),
		"authenticatable_type": keyring.From[models.User](r).Config().AuthenticatableType,
		"authenticatable_id":   user.ID,
		"confirmed_at":         at,
		"created_at":           at,
		"updated_at":           at,
	}
	for column, value := range attributes {
		row[column] = value
	}

	return db.Table("keyring_authenticators").Insert(r, row)
}
