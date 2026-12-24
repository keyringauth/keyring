package keyring

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/web"
)

// Signing someone in from a route of the application's own, as the PHP
// package's Keyring::attempt() and SignIn::as(): a provider's callback of
// its own, say, once CompleteSSO has brought an identity back.
//
// Attempt and AttemptSSO run a sign in as Keyring's own routes run it: the
// rate limits, the pipeline (with the application's own steps), risk and
// the policy, which may ask for a further factor on the challenge page.
// SignInAs signs in someone who just proved something outside the
// pipeline, such as a new account the application created. All three
// finish where every one of Keyring's sign ins finishes: the session's
// record, the device, "remember me", the events, the security log and the
// new device email.

// Attempt starts a sign in with the primary factor named, from a route of
// the application's own, as the PHP package's Keyring::attempt(): the
// factor reads the request as Keyring's own route for it does, "password"
// the username and password POST /login reads (with remember and trust),
// "passkey" the answer POST /login/passkey reads, and a primary factor of
// the application's own ([Keyring.AddPrimaryFactor]) what POST /login/{key}
// reads. It runs what that route runs (the rate limits, the pipeline, risk
// and the policy), so a user with a second factor is still asked for it,
// and answers as that route would: signed in (a redirect to where they
// were going, or the JSON with the "was this you?" alerts), or on to the
// challenge (a 202 for JSON, or a redirect to the challenge page). Use
// [Keyring.AttemptSSO] for an identity a provider vouched for.
//
// A browser someone is already signed in on is sent on as [Guest] sends
// it (the route named dashboard, else home, else the site's root), and
// nobody is signed in: put the route behind [Guest], with [BlockSession],
// as Keyring's own are. A sign in that was half done in this browser is over
// before this one starts.
//
// A refusal is the error, as the PHP package throws a ValidationException:
// a *web.InputError on the factor's field for a wrong answer (the username
// for the password, credential for a passkey, a primary factor's first
// identifying field), and a 429 for a lockout, which web.Fail answers as
// Keyring's routes do. A factor this application doesn't have, or that
// can't start a sign in, is a 404. Anything that fails on the way is
// returned too.
func (k *Keyring[U]) Attempt(r *web.Request, factor string) (*web.Response, error) {
	if auth.Check(r) {
		return Guest[U]{}.Handle(r, nil), nil
	}

	return k.signInWith(r, factor)
}

// AttemptSSO starts a sign in with whoever linked the account at the
// provider identity names, from a route of the application's own, as the
// PHP package's Keyring::attempt() with the identity on the request under
// SingleSignOn::IDENTITY: through the pipeline, as Keyring's own callback
// signs them in, and answered as [Keyring.Attempt] answers. remember is
// "remember me", which the application kept with [Keyring.StartSSO], say.
// An account nobody linked is refused as a wrong password is, on
// Config.Username. A 404 while Factors.SingleSignOn is off.
func (k *Keyring[U]) AttemptSSO(r *web.Request, identity *Identity, remember bool) (*web.Response, error) {
	if !k.config.Factors.SingleSignOn || identity == nil {
		return nil, &web.Error{Status: http.StatusNotFound}
	}
	if auth.Check(r) {
		return Guest[U]{}.Handle(r, nil), nil
	}

	// A sign in that was half done in this browser is over.
	startingSignIn(r)
	asked := ticked{remember: remember}

	box := k.startTimebox(r)
	result, err := k.attemptSSO(r, identity, asked)
	if err != nil {
		box.wait()

		return nil, err
	}
	if result.refused != nil {
		box.wait()

		return nil, k.refusedOn(r, "sso", k.config.Username, *result.refused, ReasonInvalidCredentials, authFailed)
	}

	return k.finishSignIn(r, result, asked)
}

// Proved is something a sign in with [Keyring.SignInAs] proved, as the
// PHP package's Verification::of() makes one of an authenticator: proved
// now, as its factor says.
type Proved struct {
	password      bool
	authenticator string
}

// ProvedPassword is the user's password, as Keyring's registration
// counts choosing one.
func ProvedPassword() Proved {
	return Proved{password: true}
}

// ProvedAuthenticator is one of the user's sign-in methods, by its ID:
// the link [Keyring.LinkNewAccount] returns, say.
func ProvedAuthenticator(id string) Proved {
	return Proved{authenticator: id}
}

// String names what was verified.
func (v Proved) String() string {
	if v.password {
		return "the password"
	}

	return fmt.Sprintf("authenticator %q", v.authenticator)
}

// errNotTheirs is SignInAs given something that isn't one of the user's
// sign-in methods.
var errNotTheirs = errors.New("keyring: SignInAs was given something that isn't one of the user's sign-in methods")

// errUnknownFactor is SignInAs given a sign-in method of a factor the
// application doesn't have, as the PHP package's UnknownFactor.
var errUnknownFactor = errors.New("keyring: SignInAs was given a sign-in method of a factor this application doesn't have")

// errNoIdentity is LinkedSSO or LinkNewAccount given no identity.
var errNoIdentity = errors.New("keyring: no identity was given: pass the one CompleteSSO returned")

// SignInAs signs in a user who just proved something outside the pipeline,
// as the PHP package's SignIn::as(): an account the application created at
// sign up, with what creating it proved. Nothing more is asked of them:
// neither the policy nor risk runs, so never use it for an existing
// account, which signs in with [Keyring.Attempt] and its second factor.
//
// It signs in as every one of Keyring's sign ins does: the session moves to
// a new ID, the browser's device is recorded, the session is recorded in
// the registry at the level verified reaches (each proved now, and
// counting as a fresh verification, as Verification::of() makes them,
// whatever the provider's freshness), "remember me" when remember, and
// Authenticated, the security log, and NewDeviceSignedIn with its email.
// It returns the "was this you?" alerts, which it also flashes as
// keyring.alerts. [RequireEnrollment] then sends the user to
// Config.EnrollmentURL until they have the second factor it asks for.
//
// Something in verified that isn't one of the user's sign-in methods, the
// password included, or that's of a factor this application doesn't have
// (as the PHP package throws UnknownFactor), is an error, and nobody is
// signed in. A user who may not sign in here (one the application keeps
// out, or an unverified address where registration hides who has an
// account) is refused as a wrong password, on Config.Username, and
// whoever was signed in on the browser stays signed in. A user whose
// password, address or verified method changed while it signed in is
// refused the same way, with the browser signed out; anything that fails
// on the way signs it out too.
//
// On a browser that's impersonating someone, the impersonation ends first,
// as signed_out, and the impersonator's parked session with it, as the PHP
// package's SignIn::as() ends it: nothing is left to go back to. Put a
// sign-up route behind [Guest] as well, as Keyring's own are, so a
// signed-in browser, an impersonating one too, isn't signed in as the new
// account at all.
func (k *Keyring[U]) SignInAs(r *web.Request, user *U, verified []Proved, remember bool) ([]Alert, error) {
	owner := accountOf(k.config, user)
	held, err := loadAuthenticators(r, k.config, owner, k.hasPassword(r, user))
	if err != nil {
		return nil, err
	}

	now := unixNow(r)
	var proved []verification
	for _, v := range verified {
		var found *authenticator
		for i, a := range held {
			if v.password && a.Factor == "password" || !v.password && !a.virtual && a.ID == v.authenticator {
				found = &held[i]

				break
			}
		}
		// A used-up set of recovery codes proves nothing.
		if found == nil || len(found.categories()) == 0 {
			return nil, fmt.Errorf("%w: %s", errNotTheirs, v)
		}
		// Nor does a row of a factor this application doesn't have, such
		// as a passkey with passkeys turned off.
		if found.unknown {
			return nil, fmt.Errorf("%w: %s is of %q, which this application doesn't have", errUnknownFactor, v, found.Factor)
		}

		// Proved now, so a link whose provider's sign ins are never fresh
		// still counts as fresh here, where the account didn't exist until
		// this request.
		proof := found.wouldProve(now)
		proof.AuthenticatedAt = nil
		if settings, ok := k.config.primarySettingsOf(found.Factor); ok {
			proof.PhishingResistant, proof.DeviceBound = settings.phishingResistant, settings.deviceBound
		}
		proved = append(proved, proof)
	}

	startingSignIn(r)

	return k.completeSignIn(r, user, proved, remember, false)
}

// LinkedSSO is the ID of the sign-in method the account at the provider an
// identity names is linked as, whoever it belongs to, or "" when nobody has
// linked it, as the PHP package's SingleSignOn::linked(): for a sign-up
// route of the application's own, which signs someone who signed up
// already in with [Keyring.AttemptSSO] and creates an account for anyone
// else. A nil identity is an error.
func (k *Keyring[U]) LinkedSSO(ctx context.Context, identity *Identity) (string, error) {
	if identity == nil {
		return "", errNoIdentity
	}
	linked, err := k.ssoLinked(ctx, identity)
	if err != nil || linked == nil {
		return "", err
	}

	return linked.ID, nil
}

// LinkNewAccount links the account at the provider an identity names to a
// user the application has just created with it. It stores a confirmed
// single sign-on link, as the PHP package's sign-up example does. The link
// is named after the provider's label and the address. It's stored under
// the issuer and subject's credential ID, with the provider, issuer,
// subject and address in its meta. So Keyring's own button signs the same
// user in, and a password reset unlinks it. It returns the link's ID, for
// [ProvedAuthenticator].
//
// Pass only a user you just created, never one you looked up. It skips
// what adding a sign-in method asks of an existing account: the password,
// and the freeze. What protects existing accounts is your check that the
// address isn't taken, before you create the user. Under the lock on the
// user, it refuses:
//   - a user with a password stored on their row, even one
//     AllowPasswordsWhen turns off now;
//   - a user with any stored authenticator;
//   - a user with a session record or a device, ended or not, under any
//     connection:table for the users' table;
//   - an account at the provider someone already linked;
//   - a nil identity.
//
// The session and device check is only a backstop. Both are pruned in
// time, so a user who hasn't signed in for a while may have neither. The
// emailed code every user has while codes sign in ([EmailCodesAsSignIn])
// doesn't count, as nobody adds it. Nor does a stored email-code row, which
// is set aside then.
//
// Nothing is dispatched, AuthenticatorAdded included, as the PHP package's
// example creates the row. The account is new, so there's nobody to tell.
// The security log and the new device email come with the sign in that
// follows ([Keyring.SignInAs]).
func (k *Keyring[U]) LinkNewAccount(ctx context.Context, user *U, identity *Identity) (string, error) {
	if !k.config.Factors.SingleSignOn {
		return "", errors.New("keyring: single sign-on is off, so nothing can be linked")
	}
	if identity == nil {
		return "", errNoIdentity
	}
	adding, err := k.ssoNewLink(ctx, identity)
	if err != nil {
		return "", err
	}

	owner := accountOf(k.config, user)
	var id string
	err = changing(ctx, owner, func(ctx context.Context) error {
		// The user as stored now, under the lock: a password set since the
		// caller loaded them counts, even one AllowPasswordsWhen turns off
		// now.
		stored, err := k.findUser(ctx, owner.id)
		if err != nil {
			return err
		}
		if stored == nil {
			return errors.New("keyring: LinkNewAccount found no such user")
		}
		held, err := loadAuthenticators(ctx, k.config, owner, k.hasPassword(ctx, stored))
		if err != nil {
			return err
		}
		// The emailed code every user signs in with while codes sign in
		// isn't one they added, and a new account always has it.
		held = slices.DeleteFunc(held, func(a authenticator) bool { return a.virtual && a.Factor == "email-code" })
		if len(held) > 0 || passwordOf(stored) != "" {
			return errNotNewAccount
		}
		// A user who signed in before isn't new, whatever they hold.
		signedIn, err := hasSignedIn(ctx, owner)
		if err != nil {
			return err
		}
		if signedIn {
			return errNotNewAccount
		}
		taken, err := ssoTaken(ctx, identity)
		if err != nil {
			return err
		}
		if taken {
			return fmt.Errorf("keyring: that account at [%s] is linked already", identity.Provider)
		}

		link, err := k.insertAuthenticator(ctx, owner, *adding, false)
		if err != nil {
			if db.IsUniqueViolation(err) {
				return fmt.Errorf("keyring: that account at [%s] is linked already", identity.Provider)
			}

			return err
		}
		id = link.ID

		return nil
	})

	return id, err
}

// errNotNewAccount is LinkNewAccount's refusal of a user who isn't new.
var errNotNewAccount = errors.New("keyring: LinkNewAccount only links a provider's account to a user with no sign-in method yet; link it from the user's settings instead")

// hasSignedIn reports whether the owner has a session record or a device,
// ended or not. A record counts under any connection:table for the same
// table, as ensureOneUserType reads them, since the PHP side may write
// another. A new account has neither. Both are pruned in time, so a user
// who hasn't signed in for a while may have neither too.
func hasSignedIn(ctx context.Context, owner account) (bool, error) {
	types, err := db.Table("keyring_sessions").Where("user_id", "=", owner.sessionUserID()).Pluck[string](ctx, "user_type")
	if err != nil {
		return false, err
	}
	table := tableOf(owner.sessionKind)
	for _, stored := range types {
		if tableOf(stored) == table {
			return true, nil
		}
	}
	devices, err := db.SelectOne[int64](ctx, `select count(*) from keyring_devices where authenticatable_type = ? and authenticatable_id = ?`,
		owner.kind, owner.id)

	return devices > 0, err
}
