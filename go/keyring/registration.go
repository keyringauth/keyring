package keyring

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"runtime/debug"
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
	// password, and returns them as stored: with their ID, their Email and
	// their Password's hash, which Keyring reads to mail the verification
	// link and to sign them in. Keyring only calls it for an address nobody
	// has, in a database transaction of its own. If the users table's
	// unique index refuses it (db.IsUniqueViolation), Keyring looks for the
	// address again: taken by then, it's answered like any taken address,
	// and otherwise the violation is an error like any other.
	Create(ctx context.Context, input map[string]any) (*U, error)
}

// TakenAddresses is what a [CreatesNewUsers] implements to say itself
// whether nobody new can have an address, as the Rust crate's taken(): for
// users that aren't Laravel for Go models, say. Without it, Keyring looks for
// the address in the user model's table, in the [Config.Email] column,
// whoever the application keeps from signing in, as the PHP package looks
// without global scopes: a hidden account still holds its address.
//
// Where registration hides who has an account, a taken address is mailed
// at the address its account has, which Keyring finds with the users'
// FindForLogin when the action implements this, and otherwise in the
// [Config.Email] column. Nothing is mailed when there's no such account,
// or its address isn't the one typed once both are normalised (a
// collation that matched an accent away, say), so the typed address can't
// be told that another is registered.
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
// errEmailSignInRequired refuses registering while a new account would have
// no way in: no password factor, and emailed codes that don't sign in.
var errEmailSignInRequired = errors.New("keyring: registration is on and Factors.Password is off, so a new account would have no way to sign in: turn email sign-in on with Factors.EmailCodes = keyring.EmailCodesAsSignIn(), or turn Features.Registration off")

func (k *Keyring[U]) storeRegistration(r *web.Request) *web.Response {
	// As the PHP package's EmailSignInRequired, before anything is saved:
	// a new account would have no password and no other way in.
	if !k.config.Factors.Password && !k.config.emailSignsIn() {
		return web.Fail(errEmailSignInRequired)
	}

	// The form, with its passwords as they will be hashed and checked from
	// now on, so the action's rules measure that.
	normalizePasswords(r)

	// The same answer whether the address was free or not. Nobody is
	// signed in: only a new account could be, and that would show.
	if k.config.hidesRegisteredAddresses() {
		// Never left early, so a refused form, a new account and a taken
		// address all take as long.
		box := k.startTimebox(r)
		err := k.registerQuietly(r)
		box.wait()
		if err != nil {
			return web.Fail(err)
		}

		return statusAnswerTo(r, "registration-received", k.loginURL(r))
	}

	user, err := k.registerOpenly(r)
	if err != nil {
		return web.Fail(err)
	}

	// Mailed the verification link off the request's goroutine, never
	// waited on for the answer, counted with what the address is sent if a
	// new one is asked for, as the PHP package's Registered listener mails
	// it.
	if k.config.Features.EmailVerification {
		if _, err := k.notifying(r, "registration", "mail:"+normalizeUsername(emailOf(user))); err != nil {
			return web.Fail(err)
		}
		k.sendVerificationLater(r, user)
	}
	if err := event.Dispatch(r, Registered[U]{User: user}); err != nil {
		return web.Fail(err)
	}

	// A user the application keeps out goes to sign in instead, as the PHP
	// package's signsInAfterRegistering().
	if !k.allowsSignIn(r, user) {
		return statusAnswerTo(r, "registered", k.loginURL(r))
	}

	// They just chose their password, which counts as knowing it.
	var proved []verification
	if k.hasPassword(r, user) {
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
// email goes out off the request's goroutine (r.Background), never waited
// on for the answer, and each path makes one password hash, the slowest
// thing either does.
//
// Anything the action's Create fails with or panics with, or looking for
// the address or its holder (the users' FindForLogin, for an action that
// says itself which addresses are taken) fails or panics with, or the
// taken address's hash, is reported and answered like the rest, with
// nothing sent. A validation error is the action refusing the form on
// purpose, and is returned.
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
		// address takes to answer, goes on a goroutine of its own, never
		// waited on for the answer: run before the handler returns, it
		// would hold up the next request on the same connection, which
		// would show it as well.
		r.Background(func(ctx context.Context) error {
			// Counted with what the address is sent if it's tried again.
			_, counted := k.notifying(ctx, "registration", "mail:"+email)

			return errors.Join(counted, k.sendVerificationLink(ctx, user), event.Dispatch(ctx, Registered[U]{User: user}))
		})

		return nil
	}

	// As much work as creating the account: the hash of its password. Not
	// without passwords, where nothing makes one, and the timebox evens
	// out the rest.
	if k.config.Factors.Password {
		if _, err := hash.Make(r, str.Random(32)); err != nil {
			r.Report(err)

			return nil
		}
	}

	holder, err := k.holderRecovering(r, email)
	if err != nil {
		r.Report(err)

		return nil
	}
	r.Background(func(ctx context.Context) error { return k.tellTaken(ctx, email, holder) })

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
	return "The " + attributeLabel(k.config.Email) + " has already been taken."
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
// that's taken. A unique violation for an address still free is some
// other index's, and returned, as the PHP package looks again. A panic in
// the action's Create is returned as an error, its transaction rolled
// back, with the panic's stack in the error.
func (k *Keyring[U]) createIfFree(ctx context.Context, input map[string]any, email string) (*U, error) {
	taken, err := k.addressTaken(ctx, email)
	if err != nil || taken {
		return nil, err
	}

	var user *U
	// In a transaction of its own, so the refused insert doesn't leave one
	// the caller has open unusable, as PostgreSQL would.
	err = db.Transaction(ctx, func(ctx context.Context) (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = fmt.Errorf("%w: %v\n%s", errCreatePanicked, recovered, debug.Stack())
			}
		}()
		user, err = k.creator.Create(ctx, input)

		return err
	})
	if db.IsUniqueViolation(err) {
		taken, takenErr := k.addressTaken(ctx, email)
		if takenErr != nil {
			return nil, errors.Join(err, takenErr)
		}
		if taken {
			return nil, nil
		}

		return nil, err
	}
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errNoUserCreated
	}

	return user, nil
}

// errNoUserCreated is returned when the action's Create gave no user and
// no error.
var errNoUserCreated = errors.New("keyring: the application's CreatesNewUsers gave no user")

// errCreatePanicked is returned when the action's Create panicked.
var errCreatePanicked = errors.New("keyring: the application's CreatesNewUsers panicked creating the user")

// addressTaken reports whether nobody new can have the address: the
// action says so, or an account has it, or it's held for its previous
// owner while their email change can be undone, as the PHP package's
// Registration::taken().
func (k *Keyring[U]) addressTaken(ctx context.Context, email string) (bool, error) {
	if email == "" {
		return false, nil
	}

	var taken bool
	var err error
	if own, ok := k.creator.(TakenAddresses); ok {
		taken, err = own.Taken(ctx, email)
	} else {
		taken, err = model.Query[U]().Where(k.config.Email, "=", email).Exists(ctx)
	}
	if err != nil || taken {
		return taken, err
	}

	return addressReserved(ctx, k.config, email, nil)
}

// holderRecovering is holderOf, with a panic in the users' FindForLogin
// returned as an error, with its stack, so a hidden registration answers
// a taken address like any other.
func (k *Keyring[U]) holderRecovering(ctx context.Context, email string) (holder *U, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			holder, err = nil, fmt.Errorf("%w: %v\n%s", errHolderPanicked, recovered, debug.Stack())
		}
	}()

	return k.holderOf(ctx, email)
}

// errHolderPanicked is returned when finding the account holding a taken
// address panicked.
var errHolderPanicked = errors.New("keyring: finding the account holding a taken address panicked")

// holderOf is the account holding the address, or nil: the row with it in
// the user model's table, in the Config.Email column, as the PHP package's
// pending() finds it, or what the users' FindForLogin finds with it, for
// an action that says itself which addresses are taken
// ([TakenAddresses]), whose users may not be models.
func (k *Keyring[U]) holderOf(ctx context.Context, email string) (*U, error) {
	if email == "" {
		return nil, nil
	}
	if _, own := k.creator.(TakenAddresses); own {
		return k.users.FindForLogin(ctx, email)
	}

	user, err := model.Query[U]().Where(k.config.Email, "=", email).First(ctx)
	if _, none := errors.AsType[*db.NotFoundError](err); none {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &user, nil
}

// tellTaken mails a taken address, from r.Background: another verification
// link to an account that's still waiting for one, and otherwise that
// someone tried to register with it. Counted per address like any notice,
// so the form can't be used to mail one without end.
//
// It's mailed to the address the account has, and counted under it, and
// only when that's the address typed once both are normalised. A database
// whose collation matched one to the other (an accent, say, on MySQL)
// would otherwise have the typed address told that the account's is
// registered, with an allowance of its own. Where nobody holds the
// address any more, or the action's Taken said so without an account
// FindForLogin finds, nothing is sent: there's no address on record to
// check the typed one against. The PHP package and the Rust crate mail the
// typed address.
func (k *Keyring[U]) tellTaken(ctx context.Context, email string, holder *U) error {
	if holder == nil {
		return k.tellReserved(ctx, email)
	}
	stored := normalizeUsername(emailOf(holder))
	if stored != email {
		return nil
	}

	wait, err := k.notifying(ctx, "registration", "mail:"+stored)
	if err != nil || wait != nil {
		return err
	}

	if !emailVerified(holder) {
		return k.sendVerificationLink(ctx, holder)
	}

	// To the address, not the account, as the PHP package's
	// Notification::route('mail', ...).
	return k.sendAccountMail(ctx, nil, mail.Address{Email: emailOf(holder)}, k.alreadyRegistered(ctx))
}

// tellReserved mails an address nobody has, held for the account that had
// it while its email change can be undone, that someone tried to register
// with it, as the PHP package mails a taken address with no account
// waiting for its link: at the address the reservation keeps, and only
// when that's the address typed once both are normalised, as tellTaken
// mails an account's.
func (k *Keyring[U]) tellReserved(ctx context.Context, email string) error {
	held, err := reservedFor(ctx, k.config, email)
	if err != nil || held == "" {
		return err
	}

	wait, err := k.notifying(ctx, "registration", "mail:"+normalizeUsername(held))
	if err != nil || wait != nil {
		return err
	}

	return k.sendAccountMail(ctx, nil, mail.Address{Email: held}, k.alreadyRegistered(ctx))
}

// alreadyRegistered is the email to an address that has an account,
// someone having tried to register with it: the login page's link, and
// the forgotten password page's where there's one.
func (k *Keyring[U]) alreadyRegistered(ctx context.Context) AccountEmail {
	notice := AccountEmail{Type: "already_registered", URL: k.linkTo(ctx, "login", "/login")}
	if urls.Has(ctx, "password.request") {
		notice.ResetURL = k.linkTo(ctx, "password.request", "/forgot-password")
	}

	return notice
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
// :attribute filled in as Laravel names it.
func invalidOn(field, message string) error {
	return &web.InputError{Fields: validation.Errors{{Field: field, Messages: []string{strings.ReplaceAll(message, ":attribute", attributeLabel(field))}}}}
}

// attributeLabel is a field as Laravel's messages name it, without an
// attribute of the application's: its words in snake case, with spaces,
// so email_address and emailAddress are "email address".
func attributeLabel(field string) string {
	return strings.ReplaceAll(str.Snake(field), "_", " ")
}
