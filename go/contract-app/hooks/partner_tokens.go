package hooks

import (
	"net/http"

	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"app/factors"
)

// PartnerTokenFor is the body of POST /_keyring-test/partner-token.
type PartnerTokenFor struct {
	Email *string `json:"email"`
}

// Rules checks the fields a test sends.
func (f *PartnerTokenFor) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required),
	)
}

// PartnerToken answers POST /_keyring-test/partner-token: a one-time token
// for the app's own partner factor, naming the user.
func PartnerToken(r *web.Request) *web.Response {
	input, err := r.Validate[PartnerTokenFor]()
	if err != nil {
		return web.Fail(err)
	}

	user, res := owner(r, *input.Email)
	if res != nil {
		return res
	}

	token, err := factors.IssuePartnerToken(r, user)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"token": token}).WithStatus(http.StatusCreated)
}
