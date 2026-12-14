package keyring

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"keyringauth.com/go/hosts"
)

// rebound is a transport to providers whose names resolve to the server
// when they're connected to, whatever they resolved to when they were
// checked: DNS rebinding, as a name with a short TTL does it.
func rebound(t *testing.T, publicOnly bool, server *httptest.Server, proxy func(*http.Request) (*url.URL, error)) *http.Transport {
	t.Helper()

	transport := newSSOTransport(publicOnly, proxy)
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dial(ctx, network, server.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)

	return transport
}

// counting is a server on 127.0.0.1 that counts the requests it gets.
func counting(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(server.Close)

	return server, &hits
}

func TestAnEndpointThatRebindsToAnInwardAddressIsRefusedWhenItsConnectedTo(t *testing.T) {
	t.Parallel()

	const endpoint = "http://idp.example.test/token"
	server, hits := counting(t)

	// When it's checked, the name is on the public internet.
	if hosts.IsInward(endpoint, func(string) []string { return []string{"93.184.216.34"} }) {
		t.Fatal("the endpoint is inward when it's checked")
	}

	get := func(transport *http.Transport) error {
		req, _ := http.NewRequest(http.MethodGet, endpoint, nil)
		res, err := transport.RoundTrip(req)
		if err == nil {
			_ = res.Body.Close()
		}

		return err
	}

	// When it's connected to, it's 127.0.0.1.
	if err := get(rebound(t, true, server, nil)); !errors.Is(err, errSSOInward) {
		t.Fatalf("connected: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the request reached the server")
	}

	// Without the check, it would have reached it.
	if err := get(rebound(t, false, server, nil)); err != nil || hits.Load() != 1 {
		t.Fatalf("unchecked: %v, %d", err, hits.Load())
	}
}

func TestAKeyringRequestInAPublicOnlyContextGoesOverThePublicTransport(t *testing.T) {
	t.Parallel()

	server, hits := counting(t)
	send := func(ctx context.Context) error {
		s := ssoGet(server.URL + "/jwks")
		req, _ := http.NewRequestWithContext(context.WithValue(ctx, ssoRequestKey{}, s), http.MethodGet, s.url, nil)
		res, err := ssoOnly{}.RoundTrip(req)
		if err == nil {
			_ = res.Body.Close()
		}

		return err
	}

	if err := send(ssoPublicOnly(context.Background())); !errors.Is(err, errSSOInward) || hits.Load() != 0 {
		t.Fatalf("public only: %v, %d", err, hits.Load())
	}
	if err := send(context.Background()); err != nil || hits.Load() != 1 {
		t.Fatalf("anywhere: %v, %d", err, hits.Load())
	}
}

func TestAProxyOnAnInwardAddressIsStillConnectedTo(t *testing.T) {
	t.Parallel()

	// A proxy looks the name up itself, and is the application's own.
	server, hits := counting(t)
	proxy, _ := url.Parse(server.URL)
	transport := newSSOTransport(true, http.ProxyURL(proxy))
	t.Cleanup(transport.CloseIdleConnections)

	req, _ := http.NewRequest(http.MethodGet, "http://idp.example.test/jwks", nil)
	res, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if hits.Load() != 1 {
		t.Fatal("the proxy wasn't reached")
	}
}

func TestOnlyPublicAddressesAreConnectedToOverThePublicTransport(t *testing.T) {
	t.Parallel()

	for address, refused := range map[string]bool{
		"127.0.0.1:443":          true,
		"10.0.0.1:443":           true,
		"169.254.169.254:80":     true,
		"[::1]:443":              true,
		"[::ffff:127.0.0.1]:443": true,
		"[fd00::1]:443":          true,
		"not an address":         true,
		"93.184.216.34:443":      false,
		"[2606:4700::1111]:443":  false,
	} {
		if err := refuseInward("tcp", address, nil); (err != nil) != refused {
			t.Errorf("%s: %v", address, err)
		}
	}

	if proxyAddress(&url.URL{Scheme: "http", Host: "proxy.internal"}) != "proxy.internal:80" ||
		proxyAddress(&url.URL{Scheme: "https", Host: "[::1]"}) != "[::1]:443" ||
		proxyAddress(&url.URL{Scheme: "socks5", Host: "10.0.0.1:9050"}) != "10.0.0.1:9050" {
		t.Error("a proxy's address isn't what the transport dials")
	}
}

func TestAnEndpointLetThroughOnlyForBeingPublicIsFetchedOverThePublicTransport(t *testing.T) {
	t.Parallel()

	provider := func(issuer string, private bool) *oidc {
		return &oidc{oauth2: oauth2{name: "idp", config: SSOProvider{PrivateEndpoints: private}}, issuer: issuer}
	}
	ctx := context.Background()

	for name, c := range map[string]struct {
		p        *oidc
		endpoint string
		public   bool
	}{
		"another host":              {provider("https://idp.example.test", false), "https://keys.example.test/jwks", true},
		"another port":              {provider("https://idp.example.test", false), "https://idp.example.test:8443/token", true},
		"the issuer's host":         {provider("https://idp.example.test", false), "https://idp.example.test/token", false},
		"the issuer's host and 443": {provider("https://idp.example.test", false), "https://idp.example.test:443/token", false},
		"private endpoints":         {provider("https://idp.example.test", true), "https://keys.example.test/jwks", false},
		"an issuer on this machine": {provider("http://localhost:8080", false), "https://keys.example.test/jwks", false},
	} {
		want := ssoTransport()
		if c.public {
			want = ssoPublicTransport()
		}
		if ssoTransportFor(c.p.fetching(ctx, c.endpoint)) != want {
			t.Errorf("%s: public only = %v", name, !c.public)
		}
	}

	if ssoPublicTransport() == ssoTransport() || ssoPublicTransport() != ssoPublicTransport() {
		t.Error("the public transport isn't one of its own")
	}
}
