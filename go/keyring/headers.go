package keyring

import (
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
type SecurityHeaders struct{}

// Handle runs next and sets Keyring's headers on its response.
func (SecurityHeaders) Handle(r *web.Request, next web.Next) *web.Response {
	res := next(r)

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
