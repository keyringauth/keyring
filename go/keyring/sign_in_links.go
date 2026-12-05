package keyring

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/url"
	"strconv"

	"go.laravel.com/crypt"
	"go.laravel.com/event"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Sign-in links, the button beside the code in an emailed code's sign-in
// email ([EmailCodes.Link]), as the PHP package's EmailCode::withLink(),
// SignInLinkController and RequireSignInLinks. The link carries the code,
// sealed with the application key to the sign in it was sent for, and
// nothing about it is kept on the server: the code's own record says
// whether it still works, so the link works once, as long as its code
// does and no longer than its sign in, and using either uses up both.
//
// Opening it (GET /login/challenge/email-code/link, keyring.login.link)
// changes nothing, so a mail scanner that follows it signs nobody in and
// uses nothing up. In the browser whose sign in it was sent for, the
// page's button posts the code (POST /login/challenge/email-code/link,
// keyring.login.link.store), which finishes it as typing the code would,
// through the same limits, guesses, events and log entries. Anywhere else
// (another browser, the mail app's own, a phone, a scanner) the page asks
// for the code from the email to be typed where the sign in started:
// nobody can approve a sign in from somewhere else, such as one started by
// someone who has the password. Nor is the code in the page there, as
// scanners keep what they open; whoever opened the link has the email
// it's in. It proves no more than the code. Both routes are only there
// while emailed codes send links, a 404 otherwise.

// signInLinkMark marks a sealed link, so nothing else Keyring encrypts can
// pass for one, as the PHP package's EmailCode::LINK.
const signInLinkMark = "keyring-sign-in-link"

// sendsSignInLinks reports whether emailed codes are on and send links.
func (c Config) sendsSignInLinks() bool {
	return c.Factors.EmailCodes != nil && c.Factors.EmailCodes.Link
}

// signInLink is the code, sealed with the application key to the attempt
// it was sent for, in a link to the page that opens it, after the link
// root, as the PHP package's EmailCode::linkFor(): the JSON
// ["keyring-sign-in-link", attempt ID, code, the attempt's expiry],
// encrypted as Crypt::encryptString() does, so either implementation
// opens the other's.
func (k *Keyring[U]) signInLink(ctx context.Context, current attempt, code string) (string, error) {
	sealed, err := phpJSON([]any{signInLinkMark, current.ID, code, current.ExpiresAt})
	if err != nil {
		return "", err
	}
	token, err := crypt.EncryptString(ctx, sealed)
	if err != nil {
		return "", err
	}

	return k.linkTo(ctx, "keyring.login.link", "/login/challenge/email-code/link") + "?token=" + url.QueryEscape(token), nil
}

// openedLink is what a sign-in link holds, as the PHP package's
// EmailCode::openLink() returns it: the attempt it was sent for, and, while
// the link can still sign in, its code and when it stops working (Unix
// seconds). Its code is "" once it can't: the code was used (typed or
// through the link), replaced, ran out of guesses or expired, or the sign
// in did.
type openedLink struct {
	attempt   string
	code      string
	expiresAt int64
}

// works reports whether the link can still sign in.
func (l *openedLink) works() bool {
	return l != nil && l.code != ""
}

// openSignInLink opens a sign-in link's token, or returns nil for one
// Keyring didn't seal: one that doesn't decrypt, isn't a JSON list marked
// as a link, or is missing its attempt (a string), code (a string) or
// expiry (an integer, as PHP's is_int() asks).
func openSignInLink(ctx context.Context, settings codeSettings, token string) (*openedLink, error) {
	decrypted, err := crypt.DecryptString(ctx, token)
	if err != nil {
		return nil, nil
	}

	decoder := json.NewDecoder(bytes.NewReader([]byte(decrypted)))
	decoder.UseNumber()
	var sealed []any
	if decoder.Decode(&sealed) != nil || len(sealed) < 4 || sealed[0] != signInLinkMark {
		return nil, nil
	}
	id, isID := sealed[1].(string)
	code, isCode := sealed[2].(string)
	number, isNumber := sealed[3].(json.Number)
	if !isID || !isCode || !isNumber {
		return nil, nil
	}
	attemptExpiresAt, err := strconv.ParseInt(number.String(), 10, 64)
	if err != nil {
		return nil, nil
	}

	link := &openedLink{attempt: id}
	sent, err := currentCode(ctx, attemptCodes(settings.key, id))
	if err != nil || sent == nil || attemptExpiresAt < unixNow(ctx) {
		return link, err
	}
	hashed, err := codeHash(ctx, settings.key, code)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(sent.Hash), []byte(hashed)) == 1 {
		link.code, link.expiresAt = code, min(sent.ExpiresAt, attemptExpiresAt)
	}

	return link, nil
}

// showSignInLink answers GET /login/challenge/email-code/link, the page a
// sign-in link opens, for anyone who opens it, signed in or not, as the
// PHP package's SignInLinkController. It changes nothing, but for a token
// Keyring didn't make, which goes on record (LinkRefused, sign_in_link,
// token). A link that has ended isn't logged, since mail scanners open
// links after they're used. The props: the code and where the button
// posts it, only in the browser holding the sign in; whether that's this
// browser; and when the link stops working, or nil once it can't sign in.
func (k *Keyring[U]) showSignInLink(r *web.Request) *web.Response {
	settings, _ := k.config.codeSettingsOf("email-code")
	link, err := openSignInLink(r, settings, r.URL.Query().Get("token"))
	if err != nil {
		return web.Fail(err)
	}
	if link == nil {
		if err := event.Dispatch(r, LinkRefused[U]{Link: "sign_in_link", Reason: "token"}); err != nil {
			return web.Fail(err)
		}
	}

	pending, _, err := k.currentAttempt(r, purposeLogin, 0)
	if err != nil {
		return web.Fail(err)
	}
	current := ""
	if pending != nil {
		current = pending.ID
	} else if signingIn := k.pendingEmailSignIn(r); signingIn != nil && k.config.emailSignsIn() {
		// An email sign in's link was sent for it as a sign in's is.
		current = signingIn.ID
	}

	// A browser that has started signing in again holds a newer attempt,
	// which the link's code can't finish, so for it the link has ended
	// rather than asking for a code that would only use up a guess.
	works := link.works() && (current == "" || current == link.attempt)
	sameBrowser := works && current == link.attempt

	props := map[string]any{"code": nil, "sameBrowser": sameBrowser, "url": nil, "expiresAt": nil}
	if sameBrowser {
		props["code"], props["url"] = link.code, k.signInLinkPath(r)
	}
	if works {
		props["expiresAt"] = iso8601(link.expiresAt)
	}

	return k.render(r, "sign-in-link", props)
}

// signInLinkPath is where the page's button posts, a path as the PHP
// package's route('keyring.login.link.store', absolute: false), so it posts
// back to wherever the page was opened.
func (k *Keyring[U]) signInLinkPath(r *web.Request) string {
	path := k.config.Prefix + "/login/challenge/email-code/link"
	if routed, err := urls.Route(r, "keyring.login.link.store"); err == nil {
		if parsed, err := url.Parse(routed); err == nil {
			path = parsed.EscapedPath()
		}
	}

	return path
}

// verifySignInLink answers POST /login/challenge/email-code/link, the
// page's button: the code, verified for the sign in this browser holds as
// POST /login/challenge/email-code verifies a typed one, or, for a browser
// holding no sign in but an email sign in it asked a code for, as POST
// /login/email-code verifies one. A route of its own, so it's sent with
// the headers of the form on a page an emailed link opens.
func (k *Keyring[U]) verifySignInLink(r *web.Request) *web.Response {
	if k.config.emailSignsIn() && k.pendingEmailSignIn(r) != nil {
		pending, _, err := k.currentAttempt(r, purposeLogin, 0)
		if err != nil {
			return web.Fail(err)
		}
		if pending == nil {
			return k.signInWithEmailCode(r)
		}
	}

	return k.verifyChallengeOf(r, "email-code")
}
