package actions

import (
	"strings"

	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"app/models"
)

// ValidateEmailChange checks a request to change the address, as the PHP
// package's ValidateEmailChange stub: the address normalised as a username
// is (lowercased, without spaces around it), then required, an address
// and at most 255 characters. Whether it's taken is Keyring's to check,
// which answers the same either way.
type ValidateEmailChange struct{}

// emailChange is the form.
type emailChange struct {
	Email string `json:"email"`
}

// Rules checks the address, as the stub's Validator::make().
func (f *emailChange) Rules(*web.Request) (validation.Rules, error) {
	return validation.For(f, rule.Field(&f.Email, rule.Required, rule.Email, rule.Max(255))), nil
}

// Validate returns the new address.
func (ValidateEmailChange) Validate(r *web.Request, _ *models.User) (string, error) {
	form, err := r.Validate[emailChange]()
	if err != nil {
		return "", err
	}

	return strings.ToLower(strings.TrimSpace(form.Email)), nil
}
