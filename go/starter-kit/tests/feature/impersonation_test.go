package feature_test

import (
	"context"
	"strconv"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"

	"github.com/keyringphp/keyring/go/keyring"
	"github.com/keyringphp/keyring/go/keyring/keyringtest"

	"app/bootstrap"
	"app/models"
	"app/tests"
)

// impersonating is the app with impersonation on, and an admin, the user
// with ID admin, who may impersonate anyone else.
func impersonating(admin *int64) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		k := bootstrap.NewKeyring(func(cfg *keyring.Config) { cfg.Features.Impersonation = true }).
			AllowImpersonationWhen(func(_ context.Context, impersonator, user *models.User) bool {
				return impersonator.ID == *admin && user.ID != *admin
			})
		options.Packages = []laravel.Package{k}
	})
}

// Only the user changes their profile, as only they change how they sign
// in: an admin impersonating them is refused, and nothing is saved.
func TestAnAdminImpersonatingAUserCantChangeTheirProfile(t *testing.T) {
	var adminID int64
	client := tests.New(t, impersonating(&adminID))
	kt := keyringtest.New[models.User](t, client)

	admin := tests.User(t, client, "admin@example.com", true)
	adminID = admin.ID
	app := kt.Add(admin, keyringtest.TOTP())
	user := tests.User(t, client, "taylor@example.com", true)
	tests.Enroll(t, client, user)

	browser := client.NewBrowser().WithHeader("Accept", "application/json")
	browser.PostJSON("/login", map[string]any{"email": "admin@example.com", "password": tests.Password}).AssertStatus(202)
	browser.PostJSON("/login/challenge/totp", map[string]any{"code": kt.TOTPCode(app, 0)}).AssertOK()
	browser.PostJSON("/impersonate/"+strconv.FormatInt(user.ID, 10), map[string]any{}).
		AssertOK().
		AssertJSONPath("status", "impersonation-started")

	browser.PatchJSON("/settings/profile", map[string]any{"name": "Abigail"}).
		AssertForbidden().
		AssertJSONPath("status", "impersonating")
	client.AssertDatabaseHas("users", map[string]any{"id": user.ID, "name": "Taylor"})

	// Back as the admin, their own profile saves.
	browser.DeleteJSON("/impersonate").AssertOK()
	browser.PatchJSON("/settings/profile", map[string]any{"name": "Abigail"}).AssertSuccessful()
	client.AssertDatabaseHas("users", map[string]any{"id": admin.ID, "name": "Abigail"})
}
