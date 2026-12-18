package hooks

import (
	"net/http"
	"strings"

	"go.laravel.com/str"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"

	"app/models"
)

// SupportInput is the body of POST /_keyring-test/support.
type SupportInput struct {
	Email        *string `json:"email"`
	Removes      *string `json:"removes"`
	SetsPassword bool    `json:"setsPassword"`
}

// Rules checks the fields a test sends.
func (f *SupportInput) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required),
	)
}

// Support answers POST /_keyring-test/support: what a support tool does to
// an account, removing authenticators (all or one factor) and setting a
// password without proving the previous one.
func Support(r *web.Request) *web.Response {
	input, err := r.Validate[SupportInput]()
	if err != nil {
		return web.Fail(err)
	}

	user, res := owner(r, *input.Email)
	if res != nil {
		return res
	}

	k := keyring.From[models.User](r)
	if input.Removes != nil && *input.Removes != "" {
		if *input.Removes == "all" {
			if _, err := k.ForceRemoveAllAuthenticators(r, user); err != nil {
				return web.Fail(err)
			}
		} else {
			if _, err := k.ForceRemoveAuthenticators(r, user, *input.Removes); err != nil {
				return web.Fail(err)
			}
		}
	}

	var password *string
	if input.SetsPassword {
		chosen := "support-" + strings.ToLower(str.Random(10)) + " orchard"
		if err := k.ForceSetPassword(r, user, chosen); err != nil {
			return web.Fail(err)
		}
		password = &chosen
	}

	return web.JSON(map[string]any{"password": password}).WithStatus(http.StatusCreated)
}
