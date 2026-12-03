package hosts

import (
	"net/netip"
	"strings"
)

// ipv4 is PHP's _php_filter_validate_ipv4() (ext/filter): four decimal
// numbers up to 255 between dots, none with a leading zero.
func ipv4(str string) ([4]int, bool) {
	var ip [4]int
	i, n := 0, 0

	for i < len(str) {
		if !isDigit(str[i]) {
			return ip, false
		}

		leadingZero := str[i] == '0'
		digits := 1
		number := int(str[i] - '0')
		i++

		for i < len(str) && isDigit(str[i]) {
			number = number*10 + int(str[i]-'0')
			i++
			digits++
			if number > 255 || digits > 3 {
				return ip, false
			}
		}

		if leadingZero && (number != 0 || digits > 1) {
			return ip, false
		}

		ip[n] = number
		n++

		if n == 4 {
			return ip, i == len(str)
		}
		if i >= len(str) || str[i] != '.' {
			return ip, false
		}
		i++
	}

	return ip, false
}

// ipv6 is PHP's _php_filter_validate_ipv6(): the address and its eight
// 16-bit groups. It reads an address that ends in dotted IPv4 as
// ::ffff:a.b.c.d whatever comes before it, as PHP does, so every one of
// them is IPv4-mapped to FILTER_FLAG_GLOBAL_RANGE.
func ipv6(str string) ([8]int, bool) {
	var ip [8]int

	if !strings.Contains(str, ":") {
		return ip, false
	}

	start, end := 0, len(str)
	blocks, compressed := 0, -1

	var embedded [4]int
	dotted := strings.IndexByte(str, '.') >= 0

	if dotted {
		from := strings.IndexByte(str, '.')
		for from > 0 && str[from-1] != ':' {
			from--
		}

		var ok bool
		if embedded, ok = ipv4(str[from:]); !ok {
			return ip, false
		}

		end = from
		if end < 2 {
			return ip, false
		}
		// The colon before the IPv4 address isn't a group's, unless
		// it's half of a "::".
		if str[from-2] != ':' {
			end--
		}

		blocks = 2
	}

	i := start

	for i < end {
		if str[i] == ':' {
			i++
			if i >= end {
				return ip, false
			}

			if str[i] == ':' {
				if compressed >= 0 {
					return ip, false
				}
				if blocks < 8 {
					ip[blocks] = -1
				}
				compressed = blocks
				blocks++
				i++

				if i == end {
					if blocks > 8 {
						return ip, false
					}

					break
				}
			} else if i-1 == start {
				return ip, false
			}
		}

		number, digits := 0, 0
		for i < end {
			c := str[i]
			switch {
			case isDigit(c):
				number = number*16 + int(c-'0')
			case c >= 'a' && c <= 'f':
				number = number*16 + int(c-'a') + 10
			case c >= 'A' && c <= 'F':
				number = number*16 + int(c-'A') + 10
			default:
				goto done
			}
			digits++
			i++
		}
	done:
		if blocks < 8 {
			ip[blocks] = number
		}
		if digits < 1 || digits > 4 {
			return ip, false
		}
		blocks++
		if blocks > 8 {
			return ip, false
		}
	}

	switch {
	case dotted:
		ip = [8]int{0, 0, 0, 0, 0, 0xffff, embedded[0]*256 + embedded[1], embedded[2]*256 + embedded[3]}
	case compressed >= 0 && blocks <= 8:
		offset := 8 - blocks
		for j := 7; j > compressed+offset; j-- {
			ip[j] = ip[j-offset]
		}
		for j := compressed + offset; j >= compressed; j-- {
			ip[j] = 0
		}
	}

	return ip, (compressed >= 0 && blocks <= 8) || blocks == 8
}

// validIP is filter_var($address, FILTER_VALIDATE_IP), with
// FILTER_FLAG_GLOBAL_RANGE when global: an address with a colon is read as
// IPv6, one with only dots as IPv4.
func validIP(address string, global bool) bool {
	switch {
	case strings.Contains(address, ":"):
		ip, ok := ipv6(address)

		return ok && (!global || ipv6Global(ip))
	case strings.Contains(address, "."):
		ip, ok := ipv4(address)

		return ok && (!global || ipv4Global(ip))
	}

	return false
}

// ipv4Global is whether PHP's ipv4_get_status_flags() leaves the address
// global: it isn't in a block RFC 6890 lists, or is in one it says is
// global (only 192.88.99.0/24, the 6to4 relays). Multicast isn't listed.
func ipv4Global(ip [4]int) bool {
	a, b, c := ip[0], ip[1], ip[2]

	switch {
	case a == 192 && b == 88 && c == 99:
		return true
	case a == 0,
		a == 10,
		a == 100 && b >= 64 && b <= 127,
		a == 127,
		a == 169 && b == 254,
		a == 172 && b >= 16 && b <= 31,
		a == 192 && b == 0 && c == 0,
		a == 192 && b == 0 && c == 2,
		a == 192 && b == 168,
		a == 198 && b >= 18 && b <= 19,
		a == 198 && b == 51 && c == 100,
		a == 203 && b == 0 && c == 113,
		a >= 240:
		return false
	}

	return true
}

// ipv6Global is ipv6_get_status_flags() for IPv6: global unless in one of
// the blocks it lists, other than 64:ff9b::/32, which it says is global.
func ipv6Global(ip [8]int) bool {
	zero := func(groups ...int) bool {
		for _, group := range groups {
			if group != 0 {
				return false
			}
		}

		return true
	}

	switch {
	case zero(ip[:7]...) && (ip[7] == 0 || ip[7] == 1):
		return false
	case ip[0] == 0x64 && ip[1] == 0xff9b:
		return true
	case zero(ip[:5]...) && ip[5] == 0xffff,
		ip[0] == 0x100 && zero(ip[1:4]...),
		ip[0] == 0x2001 && ip[1] <= 0x01ff,
		ip[0] == 0x2001 && ip[1] == 0x0db8,
		ip[0] == 0x2002,
		ip[0] >= 0xfc00 && ip[0] <= 0xfdff,
		ip[0] >= 0xfe80 && ip[0] <= 0xfebf:
		return false
	}

	return true
}

// notPublic is what PHP's global range lets through but isn't anywhere on
// the internet a provider could be, as the PHP package's
// Metadata::NOT_PUBLIC lists it: IPv4-compatible IPv6 (::7f00:1 is
// 127.0.0.1), the local-use NAT64 prefix, IPv6's old site-local addresses,
// and multicast. And, as the Rust port added, IPv4-translated IPv6
// (::ffff:0:0/96, RFC 2765), which reaches its IPv4 address too.
func notPublic(packed [16]byte) bool {
	var ip [8]int
	for i := range ip {
		ip[i] = int(packed[2*i])<<8 | int(packed[2*i+1])
	}

	return (ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 && ip[4] == 0 && ip[5] == 0) ||
		(ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 && ip[4] == 0xffff && ip[5] == 0) ||
		(ip[0] == 0x64 && ip[1] == 0xff9b && ip[2] == 1) ||
		ip[0]&0xffc0 == 0xfec0 ||
		ip[0]&0xff00 == 0xff00
}

// IsPublic reports whether the address is on the public internet, as the
// PHP package's Metadata::isPublic() says: PHP's FILTER_VALIDATE_IP with
// FILTER_FLAG_GLOBAL_RANGE (RFC 6890's registry) has to take it, and it
// mustn't be in the ranges that lets through but no provider could be at:
// IPv4-compatible and IPv4-translated IPv6, the local-use NAT64 prefix
// 64:ff9b:1::/48, site-local fec0::/10, and multicast, IPv4 and IPv6.
// An address on the NAT64 prefix 64:ff9b::/96 reaches the IPv4 address in
// its last 32 bits, so it's held to that one. Anything that isn't an
// address isn't public.
//
// PHP takes any IPv6 address written with dotted IPv4 at its end for an
// IPv4-mapped one, so none of them is public, except on the NAT64 prefix,
// which is read as bytes first.
func IsPublic(address string) bool {
	if packed, ok := inetPton6(address); ok && packed[0] == 0 && packed[1] == 0x64 && packed[2] == 0xff && packed[3] == 0x9b &&
		[8]byte(packed[4:12]) == [8]byte{} {
		address = netip.AddrFrom4([4]byte(packed[12:])).String()
	}

	if !validIP(address, true) {
		return false
	}

	// Symfony's IpUtils::checkIp(), which the PHP package matches the
	// ranges with, reads an address with more than one colon as IPv6.
	if strings.Count(address, ":") > 1 {
		packed, ok := inetPton6(address)

		return !ok || !notPublic(packed)
	}

	ip, _ := ipv4(address)

	return ip[0] < 224 || ip[0] > 239
}

// inetPton6 is the 16 bytes of an IPv6 address, as PHP's inet_pton()
// reads one: without a zone.
func inetPton6(address string) ([16]byte, bool) {
	if !strings.Contains(address, ":") || strings.Contains(address, "%") {
		return [16]byte{}, false
	}

	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is6() {
		return [16]byte{}, false
	}

	return ip.As16(), true
}
