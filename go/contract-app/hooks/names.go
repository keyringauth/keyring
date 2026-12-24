package hooks

import (
	"net/http"

	"go.laravel.com/db"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
)

// Rename is the body of POST /_keyring-test/name.
type Rename struct {
	Email *string `json:"email"`
	Name  *string `json:"name"`
}

// Rules checks the fields a test sends.
func (f *Rename) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required),
		rule.Field(&f.Name, rule.Required, rule.Max(255)),
	)
}

// RenameUser answers POST /_keyring-test/name: the user gets a new name,
// which the app's own rules go by (who may sign in, who may have a
// password, the policy), as the PHP app's hook renames them.
func RenameUser(r *web.Request) *web.Response {
	input, err := r.Validate[Rename]()
	if err != nil {
		return web.Fail(err)
	}

	user, res := owner(r, *input.Email)
	if res != nil {
		return res
	}

	if _, err := db.Table("users").Where("id", "=", user.ID).Update(r, db.Values{"name": *input.Name}); err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"name": *input.Name}).WithStatus(http.StatusCreated)
}
