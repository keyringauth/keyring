package keyring

import (
	"context"
	"errors"
	"net/url"

	"strings"

	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/hash"
	"go.laravel.com/mail"
	"go.laravel.com/model"
	"go.laravel.com/str"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// Registering, as the PHP package's RegisteredUserController and
// Registration. The application's [CreatesNewUsers] validates the form and
// creates the user; whether the address is free is Keyring's to decide, so
// the action can't give it away.
//
// By default nobody can use the form to find out who has an account. A
// free address, a taken one and one whose account the application keeps
// out get the same answer, in the same time, after the same validation. A
// new user is left signed out and emailed a verification link, and a taken
// address is emailed that someone tried to register with it. With
// Registration.RevealTaken the form says when an address is taken instead,
// and new users are signed in.

// CreatesNewUsers is the application's registration, as the PHP package's
// CreatesNewUsers, given to Keyring with [Keyring.CreateUsersWith].
type CreatesNewUsers[U any] interface {
	// Validate checks the registration form, the request's input, and
	// returns what Create needs, or the validation error r.Validate gives
	// for a form that isn't right. Its password fields are in Unicode's
	// NFC form by then, as Keyring hashes and checks passwords: check the
	// password with [Keyring.PasswordRules], with the name and address
	// given as its context. Don't check here whether the address is taken:
	// Keyring does, once this has passed, and by default answers the same
	// way either way. Keyring reads the address from what this returns,
	// under [Config.Email], as it will be stored.
	Validate(r *web.Request) (map[string]any, error)
	// Create creates the user from what Validate returned, hashing their
	// password. Keyring only calls it for an address nobody has, in a
	// database transaction of its own, and answers one the users table's
	// unique index refuses (db.IsUniqueViolation) as a taken address.
	Create(ctx context.Context, input map[string]any) (*U, error)
}

// TakenAddresses is what a [CreatesNewUsers] implements to say itself
// whether nobody new can have an address, as the Rust crate's taken(): for
// users that aren't Laravel Go models, say. Without it, Keyring looks for
// the address in the user model's table, in the [Config.Email] column,
// whoever the application keeps from signing in, as the PHP package looks
// without global scopes: a hidden account still holds its address.
type TakenAddresses interface {
	Taken(ctx context.Context, email string) (bool, error)
}

// CreateUsersWith has Keyring register users with creator, the
// application's registration, which [Features.Registration] needs.
func (k *Keyring[U]) CreateUsersWith(creator CreatesNewUsers[U]) *Keyring[U] {
	k.creator = creator

	return k
}

// showRegister answers GET /register with the registration page.
func (k *Keyring[U]) showRegister(r *web.Request) *web.Response {
	return k.render(r, "register", nil)
}

// storeRegistration answers POST /register.
func (k *Keyring[U]) storeRegistration(r *web.Request) *web.Response {
	// The form, with its passwords as they will be hashed and checked from
	// now on, so the action's rules measure that.
	normalizePasswords(r)

	// The same answer whether the address was free or not. Nobody is
	// signed in: only a new account could be, and that would show.
	if k.config.hidesRegisteredAddresses() {
		// Never left early, so a refused form, a new account and a taken
		// address all take as long.
		box := startTimebox(k.config.Timebox)
		err := k.registerQuietly(r)
		box.wait()
		if err != nil {
			return web.Fail(err)
		}

		return statusRedirect(r, "registration-received", "login", k.loginURL(r))
	}

	user, err := k.registerOpenly(r)
	if err != nil {
		return web.Fail(err)
	}

	// Mailed the verification link, counted with what the address is sent
	// if a new one is asked for, as the PHP package's Registered listener
	// mails it.
	if k.config.Features.EmailVerification {
		if _, err := k.notifying(r, "registration", "mail:"+normalizeUsername(emailOf(user))); err != nil {
			return web.Fail(err)
		}
		if err := k.sendVerificationLink(r, user); err != nil {
			return web.Fail(err)
		}
	}
	if err := event.Dispatch(r, Registered[U]{User: user}); err != nil {
		return web.Fail(err)
	}

	// A user the application keeps out goes to sign in instead, as the PHP
	// package's signsInAfterRegistering().
	if !k.allowsSignIn(r, user) {
		return statusRedirect(r, "registered", "login", k.loginURL(r))
	}

	// They just chose their password, which counts as knowing it.
	var proved []verification
	if passwordOf(user) != "" {
		proved = append(proved, passwordProof(r))
	}
	forgetPendingLogin(r)
	alerts, err := k.completeSignIn(r, user, proved, false, false)
	if err != nil {
		return web.Fail(err)
	}

	return k.authenticated(r, alerts)
}

// registerQuietly registers without giving away whether the address had an
// account. The caller answers the same way whatever happened here. Every
// email goes out after the answer, and each path makes one password hash,
// the slowest thing either does.
//
// Anything the action's Create fails with, or looking for the address, is
// reported and answered like the rest, with nothing sent. A validation
// error is the action refusing the form on purpose, and is returned.
func (k *Keyring[U]) registerQuietly(r *web.Request) error {
	input, err := k.validateRegistration(r)
	if err != nil {
		return err
	}
	email := k.registeredAddress(r, input)

	user, err := k.createIfFree(r, input, email)
	if _, invalid := errors.AsType[*web.InputError](err); invalid {
		return err
	}
	if err != nil {
		r.Report(err)

		return nil
	}

	if user != nil {
		// The verification link, which would show in how long a free
		// address takes to answer, goes after it.
		reportAfter(r, func(ctx context.Context) error {
			// Counted with what the address is sent if it's tried again.
			_, counted := k.notifying(ctx, "registration", "mail:"+email)

			return errors.Join(counted, k.sendVerificationLink(ctx, user), event.Dispatch(ctx, Registered[U]{User: user}))
		})

		return nil
	}

	// As much work as creating the account: the hash of its password.
	if _, err := hash.Make(r, str.Random(32)); err != nil {
		return err
	}

	pending, err := k.pendingUser(r, email)
	if err != nil {
		return err
	}
	reportAfter(r, func(ctx context.Context) error { return k.tellTaken(ctx, email, pending) })

	return nil
}

// registerOpenly registers, saying so when the address is taken, next to
// whatever else is wrong with the form.
func (k *Keyring[U]) registerOpenly(r *web.Request) (*U, error) {
	input, err := k.validateRegistration(r)
	if err != nil {
		invalid, ok := errors.AsType[*web.InputError](err)
		if !ok {
			return nil, err
		}
		email := k.registeredAddress(r, nil)
		if email == "" {
			return nil, err
		}
		taken, takenErr := k.addressTaken(r, email)
		if takenErr != nil {
			return nil, takenErr
		}
		if taken {
			invalid.Fields.Add(k.config.Email, k.alreadyTaken())
		}

		return nil, err
	}

	email := k.registeredAddress(r, input)
	user, err := k.createIfFree(r, input, email)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, invalidOn(k.config.Email, k.alreadyTaken())
	}

	return user, nil
}

// alreadyTaken is Laravel's unique rule's message on the address.
func (k *Keyring[U]) alreadyTaken() string {
	return "The " + k.config.Email + " has already been taken."
}

// validateRegistration is the action's validation, then Keyring's own
// check that the password can be hashed: whatever rules the action has, a
// password bcrypt would cut short or can't take is refused here, the same
// for every address, rather than failing only where an account is created.
func (k *Keyring[U]) validateRegistration(r *web.Request) (map[string]any, error) {
	input, err := k.creator.Validate(r)
	if err != nil {
		return nil, err
	}

	if password, ok := input["password"].(string); ok {
		if message := unhashable(password); message != "" {
			return nil, invalidOn("password", message)
		}
	}

	return input, nil
}

// registeredAddress is the address as the action validated it, which is
// how it's stored, or as it was typed when it didn't validate.
func (k *Keyring[U]) registeredAddress(r *web.Request, input map[string]any) string {
	address, ok := input[k.config.Email].(string)
	if !ok {
		typed, _ := r.Bind[map[string]any]()
		address = stringField(typed, k.config.Email)
	}

	return normalizeUsername(address)
}

// createIfFree creates the user, unless nobody new can have the address,
// or someone else registered it in the moment since it was looked for
// (the form sent twice, say), which the users table's unique index
// refused: either way it's nil, and the address is answered like any
// that's taken.
func (k *Keyring[U]) createIfFree(ctx context.Context, input map[string]any, email string) (*U, error) {
	taken, err := k.addressTaken(ctx, email)
	if err != nil || taken {
		return nil, err
	}

	var user *U
	// In a transaction of its own, so the refused insert doesn't leave one
	// the caller has open unusable, as PostgreSQL would.
	err = db.Transaction(ctx, func(ctx context.Context) error {
		created, err := k.creator.Create(ctx, input)
		user = created

		return err
	})
	if db.IsUniqueViolation(err) {
		return nil, nil
	}
	if err == nil && user == nil {
		err = errNoUserCreated
	}

	return user, err
}

// errNoUserCreated is returned when the action's Create gave no user and
// no error.
var errNoUserCreated = errors.New("keyring: the application's CreatesNewUsers gave no user")

// addressTaken reports whether nobody new can have the address: the
// action says so, or an account has it. An address held for its previous
// owner while their email change can be undone comes with step 13 of the
// port.
func (k *Keyring[U]) addressTaken(ctx context.Context, email string) (bool, error) {
	if email == "" {
		return false, nil
	}
	if own, ok := k.creator.(TakenAddresses); ok {
		return own.Taken(ctx, email)
	}

	return model.Query[U]().Where(k.config.Email, "=", email).Exists(ctx)
}

// pendingUser is the account holding the address, when nobody has
// verified it yet: whoever registered it may have lost the link, or let it
// expire.
func (k *Keyring[U]) pendingUser(ctx context.Context, email string) (*U, error) {
	user, err := k.users.FindForLogin(ctx, email)
	if err != nil || user == nil || emailVerified(user) {
		return nil, err
	}

	return user, nil
}

// tellTaken mails a taken address, after the answer: another verification
// link for an account that's still waiting for one, and otherwise that
// someone tried to register with it. Counted per address like any notice,
// so the form can't be used to mail one without end.
func (k *Keyring[U]) tellTaken(ctx context.Context, email string, pending *U) error {
	wait, err := k.notifying(ctx, "registration", "mail:"+email)
	if err != nil || wait != nil {
		return err
	}

	if pending != nil {
		return k.sendVerificationLink(ctx, pending)
	}

	notice := AccountEmail{Type: "already_registered", URL: k.linkTo(ctx, "login", "/login")}
	if urls.Has(ctx, "password.request") {
		notice.ResetURL = k.linkTo(ctx, "password.request", "/forgot-password")
	}

	return k.sendAccountMail(ctx, mail.Address{Email: email}, notice)
}

// linkTo is the route's path after the link root, by its name wherever
// the application placed Keyring's routes, or the path Keyring's own would
// have under Config.Prefix.
func (k *Keyring[U]) linkTo(ctx context.Context, name, path string) string {
	path = k.config.Prefix + path
	if routed, err := urls.Route(ctx, name); err == nil {
		if parsed, err := url.Parse(routed); err == nil {
			path = parsed.EscapedPath()
		}
	}

	return k.linkRoot(ctx) + path
}

// invalidOn is a validation error with one message on field, with its
// :attribute filled in.
func invalidOn(field, message string) error {
	return &web.InputError{Fields: validation.Errors{{Field: field, Messages: []string{strings.ReplaceAll(message, ":attribute", field)}}}}
}
