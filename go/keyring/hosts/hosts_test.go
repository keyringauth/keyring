package hosts_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/keyringphp/keyring/go/keyring/hosts"
)

func TestOnlyHTTPSOrPlainHTTPToThisMachineIsSecure(t *testing.T) {
	for _, test := range []struct {
		url    string
		local  bool
		secure bool
	}{
		{"https://idp.example.com", true, true},
		{"HTTPS://IDP.EXAMPLE.COM", false, true},
		{"https://idp.example.com:8443/x?y=1#z", false, true},
		{"https://user:pass@idp.example.com/", false, true},
		{"https://[2606:4700::1111]/", false, true},
		{"https://a.b-.", false, true},
		{"https://a-.example", false, false},
		{"https://a.b-", false, false},
		{"http://localhost:8080", true, true},
		{"http://LOCALHOST.", true, true},
		{"http://127.0.0.1:8080/x", true, true},
		{"http://[::1]/x", true, true},
		{"http://localhost:8080", false, false},
		{"http://idp.example.com", true, false},
		{"ftp://idp.example.com", true, false},
		{"not a url", true, false},
		{"", true, false},
		{"https://", true, false},
		{"https:///x", true, false},
		{"//idp.example.com/x", true, false},
		{"idp.example.com:443", true, false},
		{"https://idp_example.com", true, false},
		{"https://-a.example", true, false},
		{"https://a..b", true, false},
		{"https://" + strings.Repeat("a", 64) + ".com", true, false},
		{"https://idp.example.com/ x", true, false},
		{" https://idp.example.com", true, false},
		{"https://idp.example.com\n", true, false},
		{"https://b\xc3\xbccher.example/", true, false},
		{"https://idp.example.com:99999", true, false},
		{"https://u ser@idp.example.com", true, false},
		{"https://us%a1er@idp.example.com/", true, false},
		{"https://[fe80::1%25eth0]/", true, false},
		{"https://10.0.0.%31/x", true, false},
		// User info is checked before a host in brackets too.
		{"https://u@[::1]/", false, true},
		{"https://u:p%41@[2606:4700::1111]/", false, true},
		{"https://a@b@[::1]/", true, false},
		{"https://u%zz@[2606:4700::1111]/", true, false},
		{"https://a\\@[fec0::1]/", true, false},
	} {
		if got := hosts.IsSecure(test.url, test.local); got != test.secure {
			t.Errorf("IsSecure(%q, %v) = %v", test.url, test.local, got)
		}
	}
}

func TestLocalIsThisMachineWithOrWithoutATrailingDot(t *testing.T) {
	for url, local := range map[string]bool{
		"http://localhost":       true,
		"http://LocalHost.:8080": true,
		"http://localhost..":     true,
		"http://127.0.0.1./x":    true,
		"http://[::1]:80/":       true,
		"http://[::1]./":         false,
		"http://127.0.0.2":       false,
		"http://api.localhost":   false,
		"http://[::2]":           false,
		"not a url":              false,
	} {
		if hosts.IsLocal(url) != local {
			t.Errorf("IsLocal(%q) = %v", url, !local)
		}
	}
}

func TestAURLThatDoesNotParseIsNeverTheSameHost(t *testing.T) {
	for _, pair := range [][2]string{
		{"not a url", "not a url"},
		{"", ""},
		{"https://idp.example.com", "not a url"},
		{"not a url", "https://idp.example.com"},
		{"mailto:a@example.com", "mailto:a@example.com"},
		{"custom://host/x", "custom://host/x"},
		{"//idp.example.com/x", "//idp.example.com/x"},
		{"https://idp.example.com:99999", "https://idp.example.com:99999"},
	} {
		if hosts.SameHost(pair[0], pair[1]) {
			t.Errorf("SameHost(%q, %q)", pair[0], pair[1])
		}
	}
}

func TestTheSameHostNeedsTheSamePort(t *testing.T) {
	for _, test := range []struct {
		url, other string
		same       bool
	}{
		{"https://idp.example.com/token", "https://IDP.example.com.", true},
		{"https://idp.example.com:443/x", "https://idp.example.com", true},
		{"http://idp.example.com:80/x", "http://idp.example.com", true},
		{"custom://host:8080/x", "https://host:8080", true},
		{"https://[::1]:8443/", "https://[::1]:8443/x", true},
		{"https://idp.example.com:8443/x", "https://idp.example.com", false},
		{"http://idp.example.com/x", "https://idp.example.com", false},
		{"https://other.example.com/x", "https://idp.example.com", false},
	} {
		if got := hosts.SameHost(test.url, test.other); got != test.same {
			t.Errorf("SameHost(%q, %q) = %v", test.url, test.other, got)
		}
	}
}

func TestPrivateAndReservedAddressesArentPublic(t *testing.T) {
	for _, address := range []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "100.127.255.255", "0.0.0.0", "0.1.2.3", "192.0.0.1", "192.0.2.1", "198.18.0.1",
		"198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.255.255.255", "240.0.0.1",
		"255.255.255.255",
		"::1", "::", "::2", "::7f00:1", "::808:808", "::ffff:127.0.0.1", "::ffff:8.8.8.8",
		// IPv4-translated, which PHP's global range lets through.
		"::ffff:0:a00:1", "::ffff:0:808:808",
		"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::10.0.0.1", "64:ff9b:1::1",
		"100::1", "2001::1", "2001:1ff::1", "2001:db8::1", "2002::1",
		"fc00::1", "fdff::1", "fe80::1", "febf::1", "fec0::1", "feff::1", "ff02::1",
		// Dotted IPv4 at the end of any IPv6 address reads as IPv4-mapped.
		"2606:4700::8.8.8.8",
		// Not addresses at all.
		"", "garbage", "localhost", "01.2.3.4", "1.2.3", "127.1", "fe80::1%eth0", "1::2:3:4:5:6:7:8", "1:::2",
	} {
		if hosts.IsPublic(address) {
			t.Errorf("%s is public", address)
		}
	}

	for _, address := range []string{
		"8.8.8.8", "1.1.1.1", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.1", "192.0.1.1",
		"192.88.99.1", "198.20.0.1", "223.255.255.255",
		"2606:4700::1111", "2606:4700:0:0:0:0:0:1111", "64:ff9b::808:808", "64:ff9b::8.8.8.8",
		"64:ff9b:2::1", "100:0:0:1::1", "2001:200::1", "fe00::1", "5f00::1", "::1:0:0:2", "::ffff:1:808:808",
		"1:2:3:4:5:6:7::", "::1:2:3:4:5:6:7",
	} {
		if !hosts.IsPublic(address) {
			t.Errorf("%s isn't public", address)
		}
	}
}

// As a resolver would answer, without asking any DNS.
func resolve(host string) []string {
	return map[string][]string{
		"idp.example.com":      {"93.184.216.34"},
		"v6.example.com":       {"2606:4700::1111"},
		"metadata.example.com": {"169.254.169.254"},
		"split.example.com":    {"93.184.216.34", "::1"},
		"nat.example.com":      {"64:ff9b::a00:1"},
		"intranet":             {"10.0.0.1"},
		"public":               {"8.8.8.8"},
	}[host]
}

func TestHostsThatPointInwardCountHoweverTheyreWritten(t *testing.T) {
	for _, url := range []string{
		"https://localhost/x",
		"https://LOCALHOST./x",
		"https://api.localhost/x",
		"https://a.localhost../x",
		"https://127.0.0.1/x",
		"https://127.0.0.1./x",
		"https://2130706433/x",
		"https://0x7f.1/x",
		"https://0X7F.1/x",
		"https://0177.0.0.1/x",
		"https://127.1/x",
		"https://idp.example.0x/x",
		"https://[::1]/x",
		"https://[::ffff:127.0.0.1]/x",
		"https://[::ffff:0:a00:1]/x",
		"https://[64:ff9b::a00:1]/x",
		"https://[fe80::1%25eth0]/x",
		"https://169.254.169.254/latest",
		// parse_url() keeps the percent-encoding an HTTP client decodes.
		"https://10.0.0.%31/x",
		"https://b\xc3\xbccher.example/x",
		"https://intranet/x",
		// A name that resolves inward, by any of its addresses.
		"https://metadata.example.com/x",
		"https://split.example.com/x",
		"https://nat.example.com/x",
		// One without a dot that resolves to nothing.
		"https://nowhere/x",
		// No host at all.
		"not a url",
		"https:///x",
		"https://idp.example.com:99999/x",
	} {
		if !hosts.IsInward(url, resolve) {
			t.Errorf("%s isn't inward", url)
		}
	}

	for _, url := range []string{
		"https://8.8.8.8/x",
		"https://[2606:4700::1111]/x",
		"https://[64:ff9b::808:808]/x",
		"https://idp.example.com/x",
		"https://IDP.example.com./x",
		"https://user@idp.example.com:8443/x",
		"https://v6.example.com/x",
		"https://public/x",
		"https://under_score.example/x",
		// A name with a dot that doesn't resolve fails when it's fetched.
		"https://nothing-here.example/x",
	} {
		if hosts.IsInward(url, resolve) {
			t.Errorf("%s is inward", url)
		}
	}
}

func TestIsInwardOnlyAsksTheResolverAboutNames(t *testing.T) {
	var asked []string
	record := func(host string) []string {
		asked = append(asked, host)

		return nil
	}

	for _, url := range []string{"https://8.8.8.8/", "https://localhost/", "https://127.1/", "https://10.0.0.%31/", "https://IDP.Example.com./x"} {
		hosts.IsInward(url, record)
	}

	if len(asked) != 1 || asked[0] != "idp.example.com" {
		t.Fatalf("asked about %q", asked)
	}
}

// localhost is in every hosts file, so this asks no DNS.
func TestLookUpGivesIPv4AddressesAsIPv4(t *testing.T) {
	found := hosts.LookUp("localhost")

	if !slices.Contains(found, "127.0.0.1") {
		t.Fatalf("found %q", found)
	}
	for _, address := range found {
		if strings.HasPrefix(address, "::ffff:") {
			t.Fatalf("found %q", found)
		}
	}
}
