package keyring

import (
	"cmp"
	"fmt"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// RequireEnrollment keeps users who haven't set up what a level needs from
// going further, as the PHP package's keyring.enrolled middleware: on the
// whole application, say, so users sign in with what they have, then add a
// second factor. Recovery codes don't count, and an emailed code isn't a
// factor. A user who hasn't is answered as [Config.EnrollmentURL] says
// (the 403 enroll-first for JSON, a page visit sent there), and where a
// page visit was going is saved, with what it asks, so confirming a new
// sign-in method that meets it hands it back as continue. Guests are let
// through, so it can sit in the web group and leave them to
// auth.Authenticate, and so are Keyring's own routes, signing out,
// verifying an address, changing the password, Config.EnrollmentExcept's
// routes and EnrollmentURL's page, and a browser impersonating someone,
// which can't add anything for them. A user held until they choose a new
// password ([Keyring.RequirePasswordChange]) is let through to
// [Config.PasswordChangeURL]'s page too: the hold comes first, and sends
// them nowhere else.
//
// It goes in the web group, after AuthenticateSession, as Keyring's other
// middleware do:
//
//	route.Middleware(keyring.RequireEnrollment[models.User]{}).Group(...)                          // keyring.enrolled
//	route.Middleware(keyring.RequireEnrollment[models.User]{PhishingResistant: true}).Group(...) // keyring.enrolled:aal2,phishing-resistant
//
// The PHP package also saves the page with what a keyring:{level} on the
// same route asks; Laravel for Go doesn't tell a middleware what else a route
// runs, so give it the same options as the route's [RequireAssurance].
type RequireEnrollment[U auth.Authenticatable] struct {
	// Level is the level whose factors the user has to have set up. Zero
	// is AAL2.
	Level             Level
	DeviceBound       bool
	PhishingResistant bool
}

// enrollmentExcept are the routes a user who still has to enroll can
// reach, as the PHP package's RequireEnrollment::$except: Keyring's own
// (adding a sign-in method, confirming, devices), signing out, verifying
// their address and changing their password.
var enrollmentExcept = []string{"keyring.*", "logout", "verification.*", "user-password.update"}

// Handle lets a user who has set up enough through.
func (m RequireEnrollment[U]) Handle(r *web.Request, next web.Next) *web.Response {
	// Without the session there's no telling who's signed in, and letting
	// the request through would skip the check altogether.
	if !r.HasSession() || !hasGuard(r) {
		return web.Fail(fmt.Errorf("%w: put RequireEnrollment on a route in the web group, inside AuthenticateSession", errNoSession))
	}

	user := auth.User[U](r)
	if user == nil {
		return next(r)
	}
	k := From[U](r)
	// A browser impersonating someone can't add anything for them.
	if k.enrollmentExcepted(r) || parkedOf(r) != nil {
		return next(r)
	}
	// The hold sends a held user to change their password, and here they'd
	// be sent on to enroll, which the hold sends back: round in a loop. The
	// PHP package and the Rust crate have that loop; the hold comes first.
	if k.config.PasswordChangeURL != "" && r.Is(pathOf(k.config.PasswordChangeURL)) {
		held, err := k.holdsSession(r, user)
		if err != nil {
			return web.Fail(err)
		}
		if held {
			return next(r)
		}
	}

	required, err := m.requirement()
	if err != nil {
		return web.Fail(err)
	}
	authenticators, err := k.authenticatorsOf(r, user)
	if err != nil {
		return web.Fail(err)
	}
	if required.isMetBy(proofsOf(r, withoutFallbacks(managedOf(authenticators)))) {
		return next(r)
	}

	return k.enrollFirst(r, user, "", &required)
}

// requirement is what the level asks, with the options given, as the PHP
// package's Requirement::named().
func (m RequireEnrollment[U]) requirement() (requirement, error) {
	level := int(cmp.Or(m.Level, AAL2))
	if level < 1 || level > 3 {
		return requirement{}, fmt.Errorf("keyring: RequireEnrollment.Level is %d: give it keyring.AAL1, AAL2 or AAL3", m.Level)
	}

	required := forLevel(level)
	if m.PhishingResistant {
		required = required.phishingResistant()
	}
	if m.DeviceBound {
		required = required.deviceBound()
	}

	return required, nil
}

// enrollmentExcepted reports whether a user who still has to enroll may
// reach the route all the same. The page they're sent to is let through
// too, so it can't send them round in a loop. An entry of
// EnrollmentExcept that's empty is skipped.
func (k *Keyring[U]) enrollmentExcepted(r *web.Request) bool {
	if r.RouteIs(enrollmentExcept...) {
		return true
	}
	for _, name := range k.config.EnrollmentExcept {
		if name != "" && r.RouteIs(name) {
			return true
		}
	}

	return k.config.EnrollmentURL != "" && r.Is(pathOf(k.config.EnrollmentURL))
}
