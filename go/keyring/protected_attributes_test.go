package keyring_test

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// Protected attributes through a user model's real Updating hook, as an
// application has it: model.Update and model.Save, in and out of Keyring's
// flows and WithoutProtection.

// reserveFor holds the address for the owner, as an email change of theirs
// that moved them off it and can still be undone does.
func reserveFor(t testing.TB, client *laraveltest.Client, owner int64, address string) {
	t.Helper()

	ctx := client.Context()
	now := date.Now(ctx).UTC().Truncate(time.Second)
	encrypt := func(value string) string {
		encrypted, err := crypt.EncryptString(ctx, value)
		if err != nil {
			t.Fatal(err)
		}

		return encrypted
	}
	err := db.Table("keyring_pending_changes").Insert(ctx, db.Values{
		"id": strings.ToLower(str.ULID()), "authenticatable_type": `App\Models\User`, "authenticatable_id": owner,
		"attribute": "email", "value": encrypt("moved@example.test"), "previous_value": encrypt(address),
		"previous_value_hash": keyring.ReservedHashForTest(ctx, address),
		"confirm_token":       strings.Repeat("a", 64), "revert_token": strings.Repeat("b", 64),
		"confirmed_at": now, "applied_at": now, "revertable_until": now.Add(24 * time.Hour),
		"expires_at": now.Add(24 * time.Hour), "created_at": now, "updated_at": now,
	})
	if err != nil {
		t.Fatal(err)
	}
}

// loadUser is the user with this ID, as the model reads them.
func loadUser(t testing.TB, client *laraveltest.Client, id int64) *user {
	t.Helper()

	found, err := model.Find[user](client.Context(), id)
	if err != nil {
		t.Fatal(err)
	}

	return &found
}

func TestSavingAUserRefusesOnlyTheProtectedAttributesItChanges(t *testing.T) {
	parallel(t)

	client, _ := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	ctx := client.Context()
	var protectedErr *keyring.ProtectedAttributeError

	// model.Save writes every column, the stored password and address
	// among them, with the new values already on the model.
	taylor := loadUser(t, client, id)
	taylor.Name = "Ada"
	if err := model.Save(ctx, taylor); err != nil {
		t.Errorf("saving a new name was %v", err)
	}
	taylor.Email = "ada@example.test"
	if err := model.Save(ctx, taylor); !errors.As(err, &protectedErr) || strings.Join(protectedErr.Attributes, ",") != "email" {
		t.Errorf("saving a new address was %v", err)
	}
	if addressOf(t, client, id) != "taylor@example.test" {
		t.Fatal("the address changed outside a flow")
	}

	// model.Update writes only what changed, with the old values on the
	// model.
	taylor = loadUser(t, client, id)
	if err := model.Update(ctx, taylor, db.Values{"name": "Grace"}); err != nil {
		t.Errorf("updating the name was %v", err)
	}
	if err := model.Update(ctx, taylor, db.Values{"email": "ada@example.test", "password": "x"}); !errors.As(err, &protectedErr) || strings.Join(protectedErr.Attributes, ",") != "password,email" {
		t.Errorf("updating the address and password was %v", err)
	}

	// Inside a flow that may change them, and in a bypass, both go through.
	taylor = loadUser(t, client, id)
	taylor.Email = "ada@example.test"
	if err := model.Save(keyring.ChangingProtectedForTest(ctx), taylor); err != nil {
		t.Errorf("saving a new address in a flow was %v", err)
	}
	err := keyring.From[user](ctx).WithoutProtection(ctx, "support", func(ctx context.Context) error {
		return model.Update(ctx, loadUser(t, client, id), db.Values{"email": "grace@example.test"})
	})
	if err != nil || addressOf(t, client, id) != "grace@example.test" {
		t.Errorf("updating the address in a bypass was %v, leaving %s", err, addressOf(t, client, id))
	}
}

func TestAReservedAddressIsRefusedHoweverItsSaved(t *testing.T) {
	parallel(t)

	for name, k := range map[string]func() *keyring.Keyring[user]{
		"address protected":     func() *keyring.Keyring[user] { return emailChanges() },
		"address not protected": func() *keyring.Keyring[user] { return passwords(passwordAction{}) },
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := changingEmails(t, k())
			id := createUser(t, client, "taylor@example.test")
			reserveFor(t, client, createUser(t, client, "owner@example.test"), "held@example.test")
			ctx := client.Context()
			kr := keyring.From[user](ctx)

			for how, save := range map[string]func(ctx context.Context) error{
				"Save": func(ctx context.Context) error {
					taylor := loadUser(t, client, id)
					taylor.Email = "held@example.test"

					return model.Save(ctx, taylor)
				},
				"Update": func(ctx context.Context) error {
					return model.Update(ctx, loadUser(t, client, id), db.Values{"email": "held@example.test"})
				},
			} {
				var reservedErr *keyring.ReservedAddressError
				if err := save(keyring.ChangingProtectedForTest(ctx)); !errors.As(err, &reservedErr) {
					t.Errorf("%s in a flow was %v, want a ReservedAddressError", how, err)
				}
				if err := kr.WithoutProtection(ctx, "support", save); !errors.As(err, &reservedErr) {
					t.Errorf("%s in a bypass was %v, want a ReservedAddressError", how, err)
				}
				if err := save(ctx); err == nil {
					t.Errorf("%s outside a flow was let through", how)
				}
				if addressOf(t, client, id) != "taylor@example.test" {
					t.Fatalf("%s took the reserved address", how)
				}
			}
		})
	}
}

// pointerUser is a user whose address may be missing, a *string.
type pointerUser struct {
	ID            int64
	Name          string
	Email         *string
	Password      *string
	RememberToken *string
	CreatedAt     *time.Time
	UpdatedAt     *time.Time
}

func (pointerUser) TableName() string { return "users" }

func (u pointerUser) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

func (u pointerUser) AuthPassword() string { return textOf(u.Password) }

func (u pointerUser) AuthRememberToken() string { return textOf(u.RememberToken) }

func (u *pointerUser) Updating(ctx context.Context, values db.Values) error {
	return keyring.From[pointerUser](ctx).GuardChanges(ctx, u, values)
}

func TestAReservedAddressIsRefusedToAPointerAddress(t *testing.T) {
	parallel(t)

	client := newPointerApp(t)
	id := createUser(t, client, "taylor@example.test")
	reserveFor(t, client, createUser(t, client, "owner@example.test"), "held@example.test")
	ctx := client.Context()

	held := "held@example.test"
	found, err := model.Find[pointerUser](ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	var reservedErr *keyring.ReservedAddressError
	if err := model.Update(ctx, &found, db.Values{"email": &held}); !errors.As(err, &reservedErr) {
		t.Errorf("updating to a reserved address was %v", err)
	}
	found.Email = &held
	if err := model.Save(ctx, &found); !errors.As(err, &reservedErr) {
		t.Errorf("saving a reserved address was %v", err)
	}
	if addressOf(t, client, id) != "taylor@example.test" {
		t.Error("the reserved address was taken")
	}
}

// newPointerApp is an application with Keyring for pointerUser.
func newPointerApp(t testing.TB) *laraveltest.Client {
	t.Helper()

	database := os.Getenv("KEYRING_TEST_DATABASE_URL")
	if database == "" {
		database = "sqlite::memory:"
	}

	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver, postgres.Driver},
		Packages: []laravel.Package{keyring.New[pointerUser](func(cfg *keyring.Config) { cfg.Timebox = 0 })},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
		},
	}, laraveltest.Env(map[string]string{"DATABASE_URL": database, "BCRYPT_ROUNDS": "4"}), laraveltest.RefreshDatabase)
}

// member has no Updating hook.
func TestRegisterRefusesProtectedAttributesNothingGuards(t *testing.T) {
	parallel(t)

	for name, configure := range map[string]func(cfg *keyring.Config){
		"password changes": func(cfg *keyring.Config) { cfg.Features.UpdatePasswords = true },
		"email changes":    func(cfg *keyring.Config) { cfg.Features.EmailChanges = true },
		"its own":          func(cfg *keyring.Config) { cfg.Protected = []string{"phone"} },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[member](configure)}})
			if err == nil || !strings.Contains(err.Error(), "has no Updating hook") {
				t.Errorf("Register answered %v", err)
			}

			_, err = laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[member](configure, func(cfg *keyring.Config) { cfg.GuardChangesManually = true })}})
			if err != nil && strings.Contains(err.Error(), "Updating hook") {
				t.Errorf("Register refused an application that guards changes itself: %v", err)
			}
		})
	}

	if _, err := laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[member]()}}); err != nil {
		t.Errorf("Register refused a user type with nothing protected: %v", err)
	}
	_, err := laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[user](func(cfg *keyring.Config) { cfg.Protected = []string{"phone"} })}})
	if err != nil {
		t.Errorf("Register refused a user type with the hook: %v", err)
	}
}

func TestAChangeOfAddressForgetsTheOldAddresssResetLink(t *testing.T) {
	parallel(t)

	client, _ := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	createUser(t, client, "other@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	storeResetLink(t, client, "other@example.test", resetToken, 0)
	ctx := client.Context()

	// A save that leaves the address alone keeps it.
	if err := model.Update(ctx, loadUser(t, client, id), db.Values{"name": "Ada"}); err != nil {
		t.Fatal(err)
	}
	if count, _ := db.Table("password_reset_tokens").Count(ctx); count != 2 {
		t.Fatalf("a save that kept the address left %d reset links", count)
	}

	err := keyring.From[user](ctx).WithoutProtection(ctx, "support", func(ctx context.Context) error {
		return model.Update(ctx, loadUser(t, client, id), db.Values{"email": "ada@example.test"})
	})
	if err != nil {
		t.Fatal(err)
	}

	left, err := db.Table("password_reset_tokens").Pluck[string](ctx, "email")
	if err != nil || len(left) != 1 || left[0] != "other@example.test" {
		t.Errorf("the reset links left are %v (%v), want the other account's alone", left, err)
	}
}

type wrapped struct{}

func TestABypassFindsWhoeverIsSignedInThroughAWrappedContext(t *testing.T) {
	parallel(t)

	var k *keyring.Keyring[user]
	k = emailChanges()
	client := steppingUpWith(t, k, nil, func(route *routing.Router) {
		route.Post("/bypass", func(r *web.Request) *web.Response {
			ctx := context.WithValue(r, wrapped{}, true)
			if err := k.WithoutProtection(ctx, "support", func(context.Context) error { return nil }); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	})
	id := createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	here.PostJSON("/bypass", map[string]any{}).AssertNoContent()

	logged := loggedOf(t, client, "protection_bypassed")
	if len(logged) != 1 || logged[0].AuthenticatableID == nil || *logged[0].AuthenticatableID != id {
		t.Errorf("the bypass was logged as %+v, want about the signed-in user", logged)
	}
}
