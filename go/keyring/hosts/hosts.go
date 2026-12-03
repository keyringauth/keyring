// Package hosts tells where an identity provider's URLs point, as the PHP
// package's Keyring\Sso\Metadata does before Keyring sends a request to
// one: whether the URL is safe to send it over, whether two URLs are on
// the same host, and whether a host is, or resolves to, an address inside
// the server's network rather than on the public internet.
//
// URLs are read as PHP's parse_url() and filter_var() read them, so what
// each check takes and refuses is the PHP package's, with the Rust port's
// fixes: a URL with no host or port is never the same host as anything,
// and IPv4-translated IPv6 (::ffff:0:0/96) isn't public.
package hosts

import (
	"context"
	"net"
	"regexp"
	"strings"
	"time"
)

// IsSecure reports whether the URL is HTTPS, or with local, plain HTTP to
// this machine, for a provider run locally while developing (Keycloak in
// Docker, say). Anything else could be read or changed on its way. It has
// to be a URL PHP's FILTER_VALIDATE_URL takes, too: no spaces or other
// characters a URL can't hold, a scheme, and for HTTP(S) a host that's a
// hostname (letters, digits and inner hyphens, no underscores) or an IPv6
// address in brackets.
//
// Where the URL points is up to IsInward: an endpoint Keyring sends its
// own requests to is checked with both.
func IsSecure(url string, local bool) bool {
	if !validURL(url) {
		return false
	}

	parsed, _ := parseURL(url)
	scheme := lower(parsed.scheme)

	return scheme == "https" || (local && scheme == "http" && IsLocal(url))
}

// IsLocal reports whether the URL is on this machine: localhost, 127.0.0.1
// or [::1], with or without a trailing dot.
func IsLocal(url string) bool {
	switch host(url) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}

	return false
}

// SameHost reports whether both URLs are on the same host and port, the
// scheme's own port when they name none. A URL that doesn't parse, or has
// no host, or no port and a scheme other than HTTP(S), is never the same
// host as anything, not even itself.
func SameHost(url, other string) bool {
	name, otherName := host(url), host(other)
	number, known := port(url)
	otherNumber, otherKnown := port(other)

	return name != "" && known && otherKnown && name == otherName && number == otherNumber
}

// Resolver gives every IPv4 and IPv6 address a host name has, or none when
// it can't be resolved. LookUp asks the network's DNS; tests pass one that
// answers from a list instead. Keeping what it found for the rest of a
// request, as the PHP package's HostResolver does, is the caller's.
type Resolver func(host string) []string

var (
	hostCharacters = regexp.MustCompile(`^[a-z0-9._-]+$`)
	numericLabel   = regexp.MustCompile(`(?i)(^|\.)(0x[0-9a-f]*|[0-9]+)$`)
)

// IsInward reports whether the URL's host is, or resolves to, an address
// that isn't on the public internet: loopback, private, link-local
// (169.254.169.254, where clouds keep their metadata), carrier-grade NAT,
// multicast, or reserved, IPv4 and IPv6 alike, including IPv4 written
// inside IPv6. A host with a numeric last label is an IPv4 address written
// some other way (2130706433, 0x7f.1, 0177.0.0.1, 127.1), as a browser or
// curl would read it, and counts too, as does localhost and anything under
// it. So does a host with anything but ASCII letters, digits, dots,
// hyphens and underscores in it: an HTTP client decodes a percent-encoded
// host (10.0.0.%31) and converts a Unicode one to punycode, so it may
// reach an address this never saw. The host is read as parse_url() reads
// it, with its percent-encoding as written.
//
// A name is resolved with resolve (LookUp when it's nil), and counts when
// any of its addresses does. One with a dot that doesn't resolve is let
// through: the request to it fails anyway. One without a dot isn't: the
// HTTP client may find it where the resolver didn't look (a hosts file
// entry only for IPv6, or a search domain), and a single-label name is
// never a provider on the internet.
//
// This alone can't stop DNS rebinding. The HTTP client resolves the name
// again for itself, so a name whose answer changes between the two lookups
// can still reach an inward address. It holds against a provider's
// discovery document naming such an address, or a name that always
// resolves to one. Keyring's own requests to an endpoint this let through
// also check the address they connect to with IsPublic; a request of your
// own needs a net.Dialer Control that does the same.
func IsInward(url string, resolve Resolver) bool {
	name := host(url)

	if name == "" || name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return true
	}

	if validIP(name, false) {
		return !IsPublic(name)
	}

	if !hostCharacters.MatchString(name) || numericLabel.MatchString(name) {
		return true
	}

	if resolve == nil {
		resolve = LookUp
	}

	addresses := resolve(name)
	if len(addresses) == 0 {
		return !strings.Contains(name, ".")
	}

	for _, address := range addresses {
		if !IsPublic(address) {
			return true
		}
	}

	return false
}

// lookUpFor is how long LookUp waits for DNS: a provider's discovery
// document is read while someone waits to sign in.
const lookUpFor = 5 * time.Second

// LookUp is every IPv4 and IPv6 address the host name has, as the system's
// resolver answers within lookUpFor, or none when it can't be resolved.
func LookUp(host string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), lookUpFor)
	defer cancel()

	found, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil
	}

	// Go keeps an IPv4 address in IPv6's 16 bytes, so one can't be told
	// from an IPv4-mapped AAAA record, which leads to the same place.
	addresses := make([]string, 0, len(found))
	for _, address := range found {
		if v4 := address.To4(); v4 != nil {
			address = v4
		}
		addresses = append(addresses, address.String())
	}

	return addresses
}

// lower is PHP's strtolower(), which since PHP 8.2 changes only ASCII
// letters, whatever the locale.
func lower(text string) string {
	lowered := []byte(text)
	for i, c := range lowered {
		if c >= 'A' && c <= 'Z' {
			lowered[i] = c + 'a' - 'A'
		}
	}

	return string(lowered)
}

// host is the URL's host in lowercase, without IPv6's brackets or the
// trailing dots that name the same host, as the PHP package's
// Metadata::host() reads it, or "" for a URL with none.
func host(url string) string {
	parsed, ok := parseURL(url)
	if !ok {
		return ""
	}

	return strings.TrimRight(strings.Trim(lower(parsed.host), "[]"), ".")
}

// port is the URL's port, or its scheme's when it names none, and false
// for a scheme other than HTTP(S) with no port.
func port(url string) (int, bool) {
	parsed, ok := parseURL(url)
	if !ok {
		return 0, false
	}
	if parsed.hasPort {
		return parsed.port, true
	}

	switch lower(parsed.scheme) {
	case "https":
		return 443, true
	case "http":
		return 80, true
	}

	return 0, false
}

// urlCharacters are the bytes FILTER_SANITIZE_URL keeps, which
// FILTER_VALIDATE_URL refuses any other of.
const urlCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" +
	"$-_.+" + "!*'()," + "{}|\\^~[]`" + "<>#%\"" + ";/?:@&="

// validURL is filter_var($url, FILTER_VALIDATE_URL) as PHP 8.5 reads it
// with parse_url(): only characters a URL may hold, a scheme, and for
// HTTP(S) a host that's an IPv6 address in brackets or a hostname, and
// user info of allowed characters or percent-escapes.
func validURL(url string) bool {
	for i := range len(url) {
		if strings.IndexByte(urlCharacters, url[i]) < 0 {
			return false
		}
	}

	parsed, ok := parseURL(url)
	if !ok {
		return false
	}

	if parsed.hasScheme && (strings.EqualFold(parsed.scheme, "http") || strings.EqualFold(parsed.scheme, "https")) {
		if !parsed.hasHost {
			return false
		}

		// An IPv6 address in brackets is a host of its own, which skips the
		// hostname's check but not the user info's below.
		h := parsed.host
		address := false
		if h[0] == '[' && h[len(h)-1] == ']' {
			_, address = ipv6(h[1 : len(h)-1])
		}

		if !address && !validHostname(h) {
			return false
		}
	}

	if !parsed.hasScheme || (!parsed.hasHost && parsed.scheme != "mailto" && parsed.scheme != "news" && parsed.scheme != "file") {
		return false
	}

	return (!parsed.hasUser || validUserInfo(parsed.user)) && (!parsed.hasPass || validUserInfo(parsed.pass))
}

// validHostname is php_filter_validate_domain_ex() with
// FILTER_FLAG_HOSTNAME: up to 253 characters past a trailing dot, labels
// of up to 63 letters, digits and hyphens that start and end with a letter
// or digit. As PHP reads it, a label may end in a hyphen when it's the
// last and a dot follows, so "a.b-." passes.
func validHostname(domain string) bool {
	at := func(i int) byte {
		if i < 0 || i >= len(domain) {
			return 0
		}

		return domain[i]
	}

	end := len(domain)
	if end > 0 && domain[end-1] == '.' {
		end--
	}

	if end > 253 || at(0) == '.' || !isAlnum(at(0)) {
		return false
	}

	label := 1
	for i := 0; i < end; i++ {
		c := domain[i]

		if c == '.' {
			if at(i+1) == '.' || !isAlnum(at(i-1)) || !isAlnum(at(i+1)) {
				return false
			}
			label = 1

			continue
		}

		if label > 63 || ((c != '-' || at(i+1) == 0) && !isAlnum(c)) {
			return false
		}
		label++
	}

	return true
}

// validUserInfo is PHP's is_userinfo_valid(): letters, digits, the
// characters RFC 3986 allows in user info, and percent-escapes, whose
// first digit PHP only takes as a decimal one.
func validUserInfo(info string) bool {
	for i := 0; i < len(info); {
		c := info[i]

		switch {
		case isAlnum(c) || strings.IndexByte("-._~!$&'()*+,;=:", c) >= 0:
			i++
		case c == '%' && i+2 < len(info) && isDigit(info[i+1]) && isHex(info[i+2]):
			i += 3
		default:
			return false
		}
	}

	return true
}

func isHex(c byte) bool {
	return isDigit(c) || (c|0x20 >= 'a' && c|0x20 <= 'f')
}
