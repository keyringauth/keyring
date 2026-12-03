package hosts

import "strings"

// phpURL is what PHP's parse_url() finds in a URL, for the parts these
// checks read. A part that isn't there is empty with its has* false.
type phpURL struct {
	scheme, host, user, pass    string
	hasScheme, hasHost, hasUser bool
	hasPass, hasPort            bool
	port                        int
}

// parseURL is PHP's php_url_parse_ex2() (ext/standard/url.c), which
// parse_url() and FILTER_VALIDATE_URL read URLs with, quirks and all: it
// takes "a.com:80" for a host and port, keeps a host's percent-encoding
// as written, reads a port as strtol() does ("8a" is 8), and puts an
// underscore in place of each control character. False is parse_url()'s
// false.
func parseURL(str string) (phpURL, bool) {
	var u phpURL

	s, ue := 0, len(str)
	e := strings.IndexByte(str, ':')

	// What to read next, as the C jumps to its labels.
	const (
		parsePort = iota
		parseHost
		justPath
	)
	next := parseHost

	switch {
	case e > 0:
		next = -1
	scheme:
		for p := s; p < e; p++ {
			c := str[p]
			if isAlpha(c) || isDigit(c) || c == '+' || c == '.' || c == '-' {
				continue
			}

			switch {
			case e+1 < ue && e < cspn(str, s, ue, "?#"):
				next = parsePort
			case s+1 < ue && str[s] == '/' && str[s+1] == '/':
				s += 2
				next = parseHost
			default:
				next = justPath
			}

			break scheme
		}

		if next != -1 {
			break
		}

		if e+1 == ue {
			u.scheme, u.hasScheme = controlless(str[s:e]), true

			return u, true
		}

		if str[e+1] != '/' {
			// a.com:80 is a host and port, not a scheme.
			p := e + 1
			for p < ue && isDigit(str[p]) {
				p++
			}

			if (p == ue || str[p] == '/') && p-e < 7 {
				next = parsePort

				break
			}

			u.scheme, u.hasScheme = controlless(str[s:e]), true
			s = e + 1
			next = justPath

			break
		}

		u.scheme, u.hasScheme = controlless(str[s:e]), true

		if e+2 < ue && str[e+2] == '/' {
			s = e + 3
			next = parseHost

			if strings.EqualFold(u.scheme, "file") && e+3 < ue && str[e+3] == '/' {
				next = justPath
			}
		} else {
			next = justPath
		}
	case e == 0:
		next = parsePort
	case s+1 < ue && str[s] == '/' && str[s+1] == '/':
		s += 2
	default:
		next = justPath
	}

	if next == justPath {
		return u, true
	}

	if next == parsePort {
		p := e + 1
		pp := p
		for pp < ue && pp-p < 6 && isDigit(str[pp]) {
			pp++
		}

		switch {
		case pp-p > 0 && pp-p < 6 && (pp == ue || str[pp] == '/'):
			port, ok := strtol(str[p:pp])
			if !ok || port < 0 || port > 65535 {
				return u, false
			}
			u.port, u.hasPort = port, true
			if s+1 < ue && str[s] == '/' && str[s+1] == '/' {
				s += 2
			}
		case p == pp && pp == ue:
			return u, false
		case s+1 < ue && str[s] == '/' && str[s+1] == '/':
			s += 2
		default:
			return u, true
		}
	}

	e = cspn(str, s, ue, "/?#")

	if at := strings.LastIndexByte(str[s:e], '@'); at >= 0 {
		at += s
		if colon := strings.IndexByte(str[s:at], ':'); colon >= 0 {
			u.user, u.hasUser = controlless(str[s:s+colon]), true
			u.pass, u.hasPass = controlless(str[s+colon+1:at]), true
		} else {
			u.user, u.hasUser = controlless(str[s:at]), true
		}
		s = at + 1
	}

	// An IPv6 address in brackets has colons that aren't a port's.
	p := e
	if !(s < ue && str[s] == '[' && str[e-1] == ']') {
		if colon := strings.LastIndexByte(str[s:e], ':'); colon >= 0 {
			p = s + colon
			if u.port == 0 {
				digits := str[p+1 : e]
				if len(digits) > 5 {
					return u, false
				}
				if digits != "" {
					port, ok := strtol(digits)
					if !ok || port < 0 || port > 65535 {
						return u, false
					}
					u.port, u.hasPort = port, true
				}
			}
		}
	}

	if p-s < 1 {
		return u, false
	}

	u.host, u.hasHost = controlless(str[s:p]), true

	return u, true
}

// cspn is where the first of chars is in str between s and e, or e.
func cspn(str string, s, e int, chars string) int {
	if i := strings.IndexAny(str[s:e], chars); i >= 0 {
		return s + i
	}

	return e
}

// strtol reads a number as C's strtol() does in base 10: after any white
// space and a sign, as many digits as there are, and false with none.
func strtol(text string) (int, bool) {
	i := 0
	for i < len(text) && strings.IndexByte(" \t\n\v\f\r", text[i]) >= 0 {
		i++
	}

	negative := false
	if i < len(text) && (text[i] == '+' || text[i] == '-') {
		negative = text[i] == '-'
		i++
	}

	start, number := i, 0
	for i < len(text) && isDigit(text[i]) {
		number = number*10 + int(text[i]-'0')
		i++
	}

	if i == start {
		return 0, false
	}
	if negative {
		number = -number
	}

	return number, true
}

// controlless puts an underscore in place of each control character, as
// parse_url() does.
func controlless(part string) string {
	replaced := []byte(part)
	for i, c := range replaced {
		if c < 0x20 || c == 0x7f {
			replaced[i] = '_'
		}
	}

	return string(replaced)
}

func isAlpha(c byte) bool {
	return c|0x20 >= 'a' && c|0x20 <= 'z'
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isAlnum(c byte) bool {
	return isAlpha(c) || isDigit(c)
}
