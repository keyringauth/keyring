package actions

import (
	"strings"

	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"app/models"
)

// ValidateEmailChange checks a request to change the address, as the PHP
// package's ValidateEmailChange stub: an address, lowercased, of at most
// 255 characters. Keyring checks whether it's taken, which answers the
// same either way, confirms it with both addresses and saves it.
type ValidateEmailChange struct{}

// emailChange is the form.
type emailChange struct {
	Email string `json:"email"`
}

// Rules checks the address.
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
