package keyring

import (
	"net/http"
	"strings"

	"go.laravel.com/web"
)

// emailedLinks are the routes of the pages emailed links open. Their URLs
// carry a token or a signature, so they send no Referer to anyone.
var emailedLinks = []string{
	"password.reset",
	"verification.verify",
	"keyring.email.confirm",
	"keyring.email.revert",
	"keyring.devices.report",
	"keyring.login.link",
}

// emailedLinksForms are the routes those pages' forms post to, in the same
// order.
var emailedLinksForms = []string{
	"password.update",
	"verification.verify.store",
	"keyring.email.confirm.store",
	"keyring.email.revert.store",
	"keyring.devices.report.store",
	"keyring.login.link.store",
}

// SecurityHeaders is the middleware every Keyring route runs, as the PHP
// package's AddSecurityHeaders. Auth pages and answers are never cached,
// are only ever read as the type they say they are, and never pass their
// URL on to another site as a Referer: links from emails carry their token
// or signature in it. The application itself still gets the Referer, since
// a single-page app keeps the policy of the page it loaded on.
//
// None of them may be shown in a frame either, since several act on one
// press of a button, which is what a page on another site lines its own
// button up over. An answer that already says how it may be framed keeps
// its say. Laravel's global SecurityHeaders runs outside this one and only
// adds SAMEORIGIN where this left no X-Frame-Options, so it never weakens
// DENY.
//
// A page on another site that opens one of Keyring's in a new window keeps
// no handle on it, while a window the page opens itself, for a social login
// say, still talks back to it. An answer with an opener policy of its own
// keeps it.
//
// An Inertia app sent on from an emailed link's page, its form done, loads
// the next page in full, as the PHP package has it: the app is still
// running in the page the link opened, and swapping the next page in would
// leave it sending no Referer from every page after, signed in or not.
// Only a page on this site: a redirect anywhere else stays a redirect.
type SecurityHeaders struct{}

// Handle runs next and sets Keyring's headers on its response.
func (SecurityHeaders) Handle(r *web.Request, next web.Next) *web.Response {
	res := next(r)

	// Anything flashed for the next page is in the session already.
	if leavesEmailedLink(r, res) {
		loadInFull(res)
	}

	res.Header.Set("Cache-Control", "no-store, private")
	res.Header.Set("X-Content-Type-Options", "nosniff")
	if r.RouteIs(emailedLinks...) {
		res.Header.Set("Referrer-Policy", "no-referrer")
	} else {
		res.Header.Set("Referrer-Policy", "same-origin")
	}

	if !saysWhoMayFrame(res) {
		res.Header.Set("X-Frame-Options", "DENY")
	}

	if res.Header.Get("Cross-Origin-Opener-Policy") == "" {
		res.Header.Set("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
	}

	return res
}

// saysWhoMayFrame reports whether res has already decided how it may be
// framed: with an X-Frame-Options of its own, or a Content-Security-Policy
// that has a frame-ancestors directive. A report-only policy decides
// nothing.
func saysWhoMayFrame(res *web.Response) bool {
	if res.Header.Get("X-Frame-Options") != "" {
		return true
	}

	for _, policy := range res.Header.Values("Content-Security-Policy") {
		for directive := range strings.FieldsFuncSeq(policy, func(c rune) bool { return c == ';' || c == ',' }) {
			if words := strings.Fields(directive); len(words) > 0 && strings.EqualFold(words[0], "frame-ancestors") {
				return true
			}
		}
	}

	return false
}

// leavesEmailedLink reports whether an Inertia app is being sent on from an
// emailed link's page, its form done, to a page on this site. A form that
// failed goes back to the page it's on. A redirect anywhere else stays one:
// Inertia assigns X-Inertia-Location to window.location, where a
// javascript: URL would run in the page, as it never does from a Location.
func leavesEmailedLink(r *web.Request, res *web.Response) bool {
	return res.Status >= 300 && res.Status < 400 &&
		r.Header.Get("X-Inertia") != "" &&
		r.RouteIs(emailedLinksForms...) &&
		res.Header.Get("Location") != previousURL(r) &&
		onSite(r, absoluteOnSite(r, res.Header.Get("Location")))
}

// absoluteOnSite is a Location as an absolute URL: a path on this site
// (one slash, not // or /\, which browsers take for another host) put
// after the site's root, and anything else as it is.
func absoluteOnSite(r *web.Request, location string) string {
	if strings.HasPrefix(location, "/") && !strings.HasPrefix(location, "//") && !strings.HasPrefix(location, "/\\") {
		return siteRoot(r) + location
	}

	return location
}

// previousURL is the page the browser came from, as Laravel's
// url()->previous(): the Referer, or the one the session kept, or the
// site's root.
func previousURL(r *web.Request) string {
	if referer := r.Header.Get("Referer"); referer != "" {
		return referer
	}
	if r.HasSession() {
		if previous := r.Session().PreviousURL(); previous != "" {
			return previous
		}
	}

	return r.Root() + "/"
}

// loadInFull turns a redirect into what Inertia answers with a full page
// visit to its URL, rather than swapping the next page into the app
// already running: a 409 with X-Inertia-Location, as the PHP package's
// ChoosesFormat::loadInFull(). The response is changed where it is, so the
// cookies on it stay.
func loadInFull(res *web.Response) {
	location := res.Header.Get("Location")
	res.Status = http.StatusConflict
	res.Header.Del("Location")
	res.Header.Del("Content-Type")
	res.Header.Set("X-Inertia-Location", location)
	res.Body = nil
}
