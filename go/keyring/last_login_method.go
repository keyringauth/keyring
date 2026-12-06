package keyring

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// The method a browser last signed in with, with Features.LastLoginMethod,
// as the PHP package's LastLoginMethod: the factor key that started the
// sign in, or "sso:" and the provider's name. It's kept in a cookie rather
// than on the account, since the login page that shows it doesn't know
// who's there yet, and the page gets it as its lastLoginMethod prop. Every
// value is checked against what the login page offers before it's used.
//
// The cookie is never encrypted, so the page's scripts can read it. The
// PHP package leaves it out of EncryptCookies itself; Laravel for Go only
// takes the application's own list, so the application adds
// [Keyring.UnencryptedCookies] to it. Without that the cookie is encrypted
// like any other: the login page's prop still has the method, and only the
// page's scripts can't read it.

// LastLoginMethodCookie is the last login method cookie's name, before any
// prefix.
const LastLoginMethodCookie = "last_login_method"

// RememberLastLoginMethodWhen decides whether to remember how the browser
// signed in, with Features.LastLoginMethod, as the PHP package's
// rememberLastLoginMethodWhen(): given the request, the user and the
// method, such as by asking the application's own consent records.
// Anything but true sets no cookie and takes back the one the browser has.
// One that panics is reported and counts as false; the sign in goes ahead
// either way. Until it's given, every sign in is remembered. A consent
// cookie the page's scripts set reads as nothing unless it's in the Except
// of the web group's EncryptCookies.
func (k *Keyring[U]) RememberLastLoginMethodWhen(remember func(r *web.Request, user *U, method string) bool) *Keyring[U] {
	k.lastLoginMethodGate = remember

	return k
}

// UnencryptedCookies are the names the web group's EncryptCookies has to
// leave as they are, as the PHP package lists them in
// EncryptCookies::except(): with Features.LastLoginMethod on, the name the
// application gave the cookie in LastLoginMethod.Cookie, or else
// last_login_method and its __Host- and __Secure- forms. None with the
// feature off. Ask once Register has run, as the application's
// laravel.Options.Middleware does.
func (k *Keyring[U]) UnencryptedCookies() []string {
	switch {
	case !k.config.Features.LastLoginMethod:
		return nil
	case k.config.LastLoginMethod.Cookie != "":
		return []string{k.config.LastLoginMethod.Cookie}
	}

	return []string{LastLoginMethodCookie, "__Host-" + LastLoginMethodCookie, "__Secure-" + LastLoginMethodCookie}
}

// LastLoginMethod is the method the browser last signed in with, such as
// "passkey" or "sso:google", as the PHP package's lastLoginMethod(): "" when
// it has none the login page still offers, and with the feature off. Nor
// is the cookie from before the application was served over HTTPS read,
// under the name without its prefix: another subdomain could have set
// that one, and all that's lost is the hint until the next sign in.
func (k *Keyring[U]) LastLoginMethod(r *web.Request) string {
	if !k.config.Features.LastLoginMethod {
		return ""
	}

	method := r.CookieValue(k.lastLoginMethodCookie(r))
	if !k.offersLoginMethod(r, method) {
		return ""
	}

	return method
}

// ForgetLastLoginMethod has the browser drop the last login method cookie
// with the response, such as when the user declines consent, as the PHP
// package's forgetLastLoginMethod(). It fails on a route without
// AuthenticateSession, which gives the browser Keyring's cookies, unless
// there's nothing to drop.
func (k *Keyring[U]) ForgetLastLoginMethod(r *web.Request) error {
	return forgetCookie(r, k.lastLoginMethodCookie(r))
}

// rememberLastLoginMethod remembers what started a sign in that completed,
// unless the application says not to, in which case the browser's cookie
// goes too. Anything that fails on the way, the application's callback
// included, is reported and sets nothing: the user is already signed in,
// and that mustn't fail over a hint.
func (k *Keyring[U]) rememberLastLoginMethod(r *web.Request, user *U, proved []verification) {
	if !k.config.Features.LastLoginMethod {
		return
	}

	if err := k.rememberLoginMethod(r, user, proved); err != nil {
		laravel.Report(r, err)
	}
}

func (k *Keyring[U]) rememberLoginMethod(r *web.Request, user *U, proved []verification) error {
	method, err := k.loginMethodOf(r, user, proved)
	if err != nil || method == "" || !k.offersLoginMethod(r, method) {
		return err
	}

	name := k.lastLoginMethodCookie(r)
	// As the PHP package's cookie refuses a name it can't send.
	if err := (&http.Cookie{Name: name, Value: method}).Valid(); err != nil {
		return fmt.Errorf("keyring: the last login method can't be remembered under LastLoginMethod.Cookie %q: %w", name, err)
	}

	if !k.remembersLastLoginMethod(r, user, method) {
		return forgetCookie(r, name)
	}

	// In whole minutes, as the PHP package queues it.
	lifetime := k.config.LastLoginMethod.CookieLifetime.Truncate(time.Minute)

	return queueReadableCookie(r, name, method, lifetime, k.config.LastLoginMethod.HTTPOnly)
}

// remembersLastLoginMethod is the application's answer, from
// RememberLastLoginMethodWhen: true without one. One that panics is
// reported, and counts as false.
func (k *Keyring[U]) remembersLastLoginMethod(r *web.Request, user *U, method string) (remembers bool) {
	if k.lastLoginMethodGate == nil {
		return true
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(r, fmt.Errorf("%w: %v", errLastLoginMethodGatePanicked, recovered))
			remembers = false
		}
	}()

	return k.lastLoginMethodGate(r, user, method)
}

// errLastLoginMethodGatePanicked is RememberLastLoginMethodWhen's callback
// panicking.
var errLastLoginMethodGatePanicked = errors.New("keyring: RememberLastLoginMethodWhen panicked")

// loginMethodOf is what started the sign in: the first factor proved, or
// for single sign-on, "sso:" and the provider the user's link was made
// with. "" for a sign in that proved nothing, or a link that's gone.
func (k *Keyring[U]) loginMethodOf(r *web.Request, user *U, proved []verification) (string, error) {
	if len(proved) == 0 {
		return "", nil
	}
	first := proved[0]
	if first.Factor != "sso" {
		return first.Factor, nil
	}
	if first.Authenticator == nil {
		return "", nil
	}

	held, err := k.authenticatorsOf(r, user)
	if err != nil {
		return "", err
	}
	for _, link := range held {
		if link.ID == *first.Authenticator && link.Factor == "sso" {
			if provider, _ := metaValue(link.Meta, "provider").(string); provider != "" {
				return "sso:" + provider, nil
			}
		}
	}

	return "", nil
}

// checkLastLoginMethodCookie refuses a LastLoginMethod.Cookie another
// cookie has, as the PHP package checks it at boot: the session cookie's
// (sessionCookie), the device cookie's, "remember me"'s or the
// known-browser cookie's, under its plain or prefixed name. Left
// unencrypted, it would send that cookie unencrypted too, and set over its
// value.
func checkLastLoginMethodCookie(cfg Config, sessionCookie string) error {
	name := cfg.LastLoginMethod.Cookie
	if !cfg.Features.LastLoginMethod || name == "" {
		return nil
	}

	for _, taken := range []string{sessionCookie, cfg.Devices.Cookie, deviceCookie, cfg.Sessions.RememberCookie, rememberedCookie, browserCookie} {
		if taken != "" && (name == taken || name == "__Host-"+taken || name == "__Secure-"+taken) {
			return fmt.Errorf("keyring: LastLoginMethod.Cookie is %q, which another cookie has: the session's, the device's or \"remember me\"'s. Set it to a name of its own, or leave it empty for last_login_method", name)
		}
	}

	return nil
}

// lastLoginMethodCookie is LastLoginMethod.Cookie, or last_login_method
// with the prefix the application's setup allows:
// __Host-last_login_method over HTTPS.
func (k *Keyring[U]) lastLoginMethodCookie(r *web.Request) string {
	return cookieName(config.From(r), k.config.LastLoginMethod.Cookie, LastLoginMethodCookie)
}

// offersLoginMethod reports whether the login page offers the method: the
// password while Factors.Password is on, passkeys while they're on, an
// emailed code while codes sign in (EmailCodesAsSignIn), a primary factor
// of the application's own, or a provider single sign-on has a button for,
// one that can be built. Anything else, such as a value someone planted in
// the browser, counts for nothing. Every primary factor of the
// application's own counts, since starting a sign in is all one does.
func (k *Keyring[U]) offersLoginMethod(r *web.Request, method string) bool {
	if provider, ok := strings.CutPrefix(method, "sso:"); ok {
		if !k.config.ssoRoutes() || !urls.Has(r, "keyring.sso.redirect") {
			return false
		}
		_, err := k.config.SSO.provider(provider)

		return err == nil
	}

	switch method {
	case "password":
		return k.config.Factors.Password
	case "passkey":
		return k.config.Factors.Passkeys
	case "email-code":
		return k.config.emailSignsIn()
	}
	_, primary := k.config.primarySettingsOf(method)

	return primary
}
