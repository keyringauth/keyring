package hooks

import (
	"net/http"

	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"

	"app/models"
)

// Hold is the body of POST /_keyring-test/password-hold.
type Hold struct {
	Email  *string `json:"email"`
	Reason *string `json:"reason"`
}

// Rules checks the fields a test sends.
func (f *Hold) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required),
	)
}

// HoldPassword answers POST /_keyring-test/password-hold: the user is held
// until they choose a new password, as the PHP app's hook holds them with
// Keyring::requirePasswordChange(), and the answer says whether they are.
func HoldPassword(r *web.Request) *web.Response {
	input, err := r.Validate[Hold]()
	if err != nil {
		return web.Fail(err)
	}

	user, res := owner(r, *input.Email)
	if res != nil {
		return res
	}

	reason := ""
	if input.Reason != nil {
		reason = *input.Reason
	}
	held, err := keyring.From[models.User](r).RequirePasswordChange(r, user, reason)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"held": held}).WithStatus(http.StatusCreated)
}
