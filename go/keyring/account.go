package keyring

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"go.laravel.com/auth"
)

// account is a user as Keyring's tables and rate limits name them. The PHP
// package names a user's type two ways, so it carries both, and each table
// reads the one it keeps.
type account struct {
	// id is the user's ID.
	id int64
	// kind is [Config.AuthenticatableType], as keyring_authenticators,
	// keyring_devices and keyring_failure_counts keep it.
	kind string
	// sessionKind is [Config.SessionUserType], as keyring_sessions keeps it.
	sessionKind string
}

// accountOf returns the account of user.
func accountOf[U any](cfg Config, user *U) account {
	return account{id: idOf(user), kind: cfg.AuthenticatableType, sessionKind: cfg.SessionUserType}
}

// key names the account in rate limits, as the PHP package's
// Throttle::account() does: by its type as well as its ID, so two kinds of
// account with the same ID don't share a count.
func (a account) key() string {
	return "user:" + a.kind + ":" + strconv.FormatInt(a.id, 10)
}

// sessionUserID is the user's ID as keyring_sessions keeps it: as text,
// since the PHP package's table takes any key.
func (a account) sessionUserID() string {
	return strconv.FormatInt(a.id, 10)
}

// idOf returns the user's ID, which Keyring's tables keep as a big integer,
// as the PHP package's morphs() makes the column. It panics when the user
// type has no integer ID field, since that's a mistake in the program, as
// auth's does.
func idOf[U any](user *U) int64 {
	field := fieldOf(user, "ID", "int64")
	switch field.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return field.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return int64(field.Uint())
	}

	panic(fmt.Sprintf("keyring: %T.ID is a %s, but Keyring keeps users by integer IDs", user, field.Type()))
}

// checkIdentifier refuses a user whose AuthIdentifier isn't its ID as
// strconv.FormatInt writes it, before auth.Login keeps that identifier in
// the session: Keyring reads the signed-in user's ID back from it, and keeps
// users by their ID, so the session would be another user's, or no one's,
// to Keyring.
func checkIdentifier[U auth.Authenticatable](user *U) error {
	if got, want := (*user).AuthIdentifier(), strconv.FormatInt(idOf(user), 10); got != want {
		return fmt.Errorf("keyring: %T's AuthIdentifier returned %q for the user whose ID is %s: it must return the ID as strconv.FormatInt writes it, since Keyring keeps users by their ID", *user, got, want)
	}

	return nil
}

// passwordOf returns the user's password hash, or "" for a user who has
// none, as auth reads it: from the user type's AuthPassword.
func passwordOf[U auth.Authenticatable](user *U) string {
	return (*user).AuthPassword()
}

// emailOf returns the user's email address.
func emailOf[U any](user *U) string {
	return textOf(user, "Email")
}

// fieldOf returns the user's field called name, as auth reads it.
func fieldOf[U any](user *U, name, want string) reflect.Value {
	field := reflect.ValueOf(user).Elem().FieldByName(name)
	if !field.IsValid() {
		panic(fmt.Sprintf("keyring: users sign in with a %s field, but %T has none: add %s %s", name, user, name, want))
	}

	return field
}

// textOf returns a string or *string field's value.
func textOf[U any](user *U, name string) string {
	field := fieldOf(user, name, "string")
	switch {
	case field.Kind() == reflect.String:
		return field.String()
	case field.Kind() == reflect.Pointer && field.Type().Elem().Kind() == reflect.String:
		if field.IsNil() {
			return ""
		}

		return field.Elem().String()
	}

	panic(fmt.Sprintf("keyring: %T.%s is a %s, but it must be a string or a *string", user, name, field.Type()))
}

// normalizeUsername is a typed username as Keyring looks it up, as the PHP
// package's Keyring::normalizeUsername(): without the spaces around it, and
// in lower case, so Taylor@Example.com finds taylor@example.com.
func normalizeUsername(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

// checkUserType refuses a user type Keyring can't read, so the mistake
// stops the application at startup rather than panicking once someone has
// signed in: a struct with an integer ID, and an Email that's a string or a
// *string. The password hash and the remember token come from the type's
// auth.Authenticatable methods, as auth reads them, which the compiler
// checks.
func checkUserType[U any]() error {
	user := reflect.TypeFor[U]()
	if user.Kind() != reflect.Struct {
		return fmt.Errorf("keyring: the user type %s isn't a struct: Keyring reads its ID and Email fields", user)
	}

	var problems []string
	if field, ok := user.FieldByName("ID"); !ok {
		problems = append(problems, "it has no ID field: add ID int64")
	} else if !slices.Contains([]reflect.Kind{reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64}, field.Type.Kind()) {
		problems = append(problems, fmt.Sprintf("its ID is a %s, but Keyring keeps users by integer IDs", field.Type))
	}
	field, ok := user.FieldByName("Email")
	switch {
	case !ok:
		problems = append(problems, "it has no Email field: add Email string")
	case field.Type.Kind() != reflect.String && !(field.Type.Kind() == reflect.Pointer && field.Type.Elem().Kind() == reflect.String):
		problems = append(problems, fmt.Sprintf("its Email is a %s, but it must be a string or a *string", field.Type))
	}

	if len(problems) == 0 {
		return nil
	}

	return fmt.Errorf("keyring: users sign in as %s, but %s", user, strings.Join(problems, "; "))
}
