package hosts

import "testing"

// What PHP 8.5's parse_url() makes of each, as checked against it.
func TestURLsAreParsedAsParseURLParsesThem(t *testing.T) {
	for _, test := range []struct {
		url    string
		ok     bool
		scheme string
		host   string
		port   int
		user   string
	}{
		{"https://idp.example.com/x", true, "https", "idp.example.com", -1, ""},
		{"https://user:pass@idp.example.com:8443/x", true, "https", "idp.example.com", 8443, "user"},
		{"https://a@b@c.com/", true, "https", "c.com", -1, "a@b"},
		{"https://[::1]:8080/", true, "https", "[::1]", 8080, ""},
		{"https://[::1]/", true, "https", "[::1]", -1, ""},
		{"https://10.0.0.%31/x", true, "https", "10.0.0.%31", -1, ""},
		{"https://idp\x01.example.com/", true, "https", "idp_.example.com", -1, ""},
		{"https://host:8a/", true, "https", "host", 8, ""},
		{"https://host:+80/", true, "https", "host", 80, ""},
		{"https://host: 80/", true, "https", "host", 80, ""},
		{"https://host:/", true, "https", "host", -1, ""},
		{"https://host?x:1", true, "https", "host", -1, ""},
		{"a.com:80", true, "", "a.com", 80, ""},
		{"a.com:80/x", true, "", "a.com", 80, ""},
		{"//idp.example.com:443/x", true, "", "idp.example.com", 443, ""},
		{"x:1234567", true, "x", "", -1, ""},
		{"mailto:a@example.com", true, "mailto", "", -1, ""},
		{"https:", true, "https", "", -1, ""},
		{"file:///etc/passwd", true, "file", "", -1, ""},
		{"https://host:65536/", false, "", "", -1, ""},
		{"https://host:-1/", false, "", "", -1, ""},
		{"https://host:123456/", false, "", "", -1, ""},
		{"https://host:x/", false, "", "", -1, ""},
		{"https://:443/x", false, "", "", -1, ""},
		{"https:///x", false, "", "", -1, ""},
		{":80", false, "", "", -1, ""},
		{":", false, "", "", -1, ""},
	} {
		u, ok := parseURL(test.url)
		port := -1
		if u.hasPort {
			port = u.port
		}

		if ok != test.ok || (ok && (u.scheme != test.scheme || u.host != test.host || port != test.port || u.user != test.user)) {
			t.Errorf("%q: %v %+v", test.url, ok, u)
		}
	}
}

func TestIPv6IsReadAsPHPReadsIt(t *testing.T) {
	for address, valid := range map[string]bool{
		"::":                    true,
		"::1":                   true,
		"1::":                   true,
		"1:2:3:4:5:6:7:8":       true,
		"1:2:3:4:5:6:7::":       true,
		"::1:2:3:4:5:6:7":       true,
		"::1.2.3.4":             true,
		"1:2:3:4:5:6:1.2.3.4":   true,
		"0001::1":               true,
		"1::2:3:4:5:6:7:8":      false,
		"1:2:3:4:5:6:7:8:9":     false,
		"1:2:3:4:5:6:7":         false,
		":1::":                  false,
		"1:::2":                 false,
		"1::2::3":               false,
		"00000::1":              false,
		"::ffff:01.2.3.4":       false,
		"1:2:3:4:5:6:7:1.2.3.4": false,
		"fe80::1%eth0":          false,
		"1.2.3.4":               false,
		"1:2:3:4:5:6:7:8:":      false,
		"":                      false,
	} {
		if _, ok := ipv6(address); ok != valid {
			t.Errorf("%q: valid = %v", address, ok)
		}
	}
}
