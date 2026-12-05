package keyring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/httpclient"

	"keyringauth.com/go/hosts"
	"keyringauth.com/go/jose"
)

// What Keyring reads from identity providers, as the PHP package's
// Metadata: their discovery documents and signing keys, cached in
// SSO.Store for SSO.CacheFor once they've been checked, so a sign in
// doesn't wait on two more requests, and one that's no use isn't kept.
//
// A provider rotates its keys by publishing the new one before signing
// with it. A token signed with a key Keyring hasn't seen sends it back for
// the keys again, but only once a minute for each provider: a stranger
// making up key IDs can't have Keyring ask the provider for its keys with
// every request they send.
//
// A document or key set that couldn't be read isn't asked for again for
// ssoFailureFor, so while a provider is down, or has stopped answering,
// each request that needs it (a stranger's notification, say) fails at
// once rather than making a request of its own.

// refetchKeysEvery is how often a provider's keys may be read again past
// the cache, the PHP package's Metadata::REFETCH_EVERY.
const refetchKeysEvery = 60 * time.Second

// ssoFailureFor is how long a document or key set that couldn't be read is
// left before it's asked for again, the PHP package's
// Metadata::FAILURE_FOR: long enough that a provider that's down isn't
// asked with every request, and short enough that it's read again soon
// after it's back.
const ssoFailureFor = 30 * time.Second

// ssoBodyLimit is the most of a provider's answer Keyring reads, 1 MiB: a
// discovery document, a key set or a token response is a few kilobytes, so
// one that's bigger is refused rather than read into memory.
const ssoBodyLimit = 1 << 20

// ssoTransport is the connections every request to a provider goes over,
// made once: 5 seconds to connect, and nothing of the application's own
// client's (its proxy, certificates or transport).
var ssoTransport = sync.OnceValue(func() *http.Transport {
	return newSSOTransport(false, http.ProxyFromEnvironment)
})

// ssoPublicTransport is ssoTransport for an endpoint that was only let
// through because it's on the public internet (oidc's mayFetch), which
// refuses to connect anywhere else. hosts.IsInward looked the name up
// once, and the connection looks it up again, so a name whose answer
// changes in between (DNS rebinding) would otherwise reach the server's
// own services with the client secret. Its connections are its own, so
// none made without the check is reused for a request that needs it.
var ssoPublicTransport = sync.OnceValue(func() *http.Transport {
	return newSSOTransport(true, http.ProxyFromEnvironment)
})

// errSSOInward is a connection to a provider's endpoint refused because
// the address its name resolved to isn't on the public internet.
var errSSOInward = errors.New("keyring: the identity provider's endpoint resolved to a private or local address")

// newSSOTransport is a transport to providers, through the proxy proxyFor
// names for a request (the environment's), that with publicOnly connects
// only to public addresses (refuseInward). A connection to a proxy is the
// application's own, and isn't checked: the proxy looks the name up.
func newSSOTransport(publicOnly bool, proxyFor func(*http.Request) (*url.URL, error)) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = proxyFor
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport.DialContext = dialer.DialContext
	if !publicOnly {
		return transport
	}

	var proxies sync.Map
	transport.Proxy = func(req *http.Request) (*url.URL, error) {
		if proxyFor == nil {
			return nil, nil
		}
		proxy, err := proxyFor(req)
		if proxy != nil {
			proxies.Store(proxyAddress(proxy), true)
		}

		return proxy, err
	}
	checked := &net.Dialer{Timeout: dialer.Timeout, KeepAlive: dialer.KeepAlive, Control: refuseInward}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if _, proxy := proxies.Load(address); proxy {
			return dialer.DialContext(ctx, network, address)
		}

		return checked.DialContext(ctx, network, address)
	}

	return transport
}

// refuseInward is a net.Dialer's Control, which refuses to connect to an
// address hosts.IsPublic doesn't take: it's called with the address the
// name resolved to, just before the connection is made.
func refuseInward(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil || !hosts.IsPublic(host) {
		return errSSOInward
	}

	return nil
}

// proxyAddress is the host and port a proxy's URL connects to, with its
// scheme's port when it names none, as the transport dials it.
func proxyAddress(proxy *url.URL) string {
	if proxy.Port() != "" {
		return net.JoinHostPort(proxy.Hostname(), proxy.Port())
	}
	port := map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}[proxy.Scheme]

	return net.JoinHostPort(proxy.Hostname(), port)
}

// ssoPublicOnlyKey marks a context whose requests to a provider go over
// ssoPublicTransport.
type ssoPublicOnlyKey struct{}

// ssoPublicOnly is the context with its requests to a provider made only
// to public addresses.
func ssoPublicOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, ssoPublicOnlyKey{}, true)
}

// ssoTransportFor is the transport a request in the context goes over.
func ssoTransportFor(ctx context.Context) *http.Transport {
	if publicOnly, _ := ctx.Value(ssoPublicOnlyKey{}).(bool); publicOnly {
		return ssoPublicTransport()
	}

	return ssoTransport()
}

// ssoRequest is a request to a provider, as the PHP package's
// Metadata::http() makes one: briefly, asking for JSON, and only the URL
// it was given. A redirect isn't followed, so a provider's endpoint can't
// hand the request, and what's in it, to somewhere else.
//
// It goes through the application's HTTP client, so a test's fake
// (httpclienttest) answers it, but what reaches the provider is only what
// Keyring wrote: the headers, query, retries and transport the
// application gave its own client are left behind (ssoOnly), so a token
// meant for another API never goes to an identity provider, and a refused
// code isn't sent again.
type ssoRequest struct {
	method string
	url    string
	header http.Header
	// form is the body, sent form-encoded; nil for none.
	form url.Values
}

// ssoRequestKey is where the request is in its context, for ssoOnly.
type ssoRequestKey struct{}

// ssoGet is a GET of the URL, asking for JSON.
func ssoGet(url string) ssoRequest {
	return ssoRequest{method: http.MethodGet, url: url, header: http.Header{"Accept": {"application/json"}}}
}

// send sends the request, and answers whatever the provider answered,
// whatever its status, read up to ssoBodyLimit. An error is a provider
// that couldn't be reached, or answered with more than that.
func (s ssoRequest) send(ctx context.Context) (*httpclient.Response, error) {
	client := httpclient.Transport(ssoOnly{}).
		CheckRedirect(func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }).
		Timeout(10 * time.Second).
		TotalTimeout(10 * time.Second).
		Retry(0)
	for name, values := range s.header {
		client = client.Header(name, values[0])
	}
	if s.form != nil {
		client = client.Form(s.form)
	}

	res, err := client.Send(context.WithValue(ctx, ssoRequestKey{}, s), s.method, s.url)
	if failed, ok := errors.AsType[*httpclient.StatusError](err); ok {
		res, err = failed.Response, nil
	}
	if err != nil {
		return nil, err
	}
	// A fake's answer never reached ssoOnly's limit.
	if len(res.Body) > ssoBodyLimit {
		return nil, errSSOBodyTooLarge
	}

	return res, nil
}

// errSSOBodyTooLarge is a provider answering with more than ssoBodyLimit.
var errSSOBodyTooLarge = errors.New("keyring: the identity provider answered with more than 1 MiB")

// ssoOnly sends the request Keyring wrote, which is in the context, in
// place of the one the application's client made of it, over
// ssoTransport, or ssoPublicTransport when its context is ssoPublicOnly. It
// never follows a redirect.
type ssoOnly struct{}

func (ssoOnly) RoundTrip(made *http.Request) (*http.Response, error) {
	s, ok := made.Context().Value(ssoRequestKey{}).(ssoRequest)
	if !ok || made.Response != nil {
		return nil, errors.New("keyring: only Keyring's own requests go to an identity provider")
	}

	var body io.Reader
	if s.form != nil {
		body = strings.NewReader(s.form.Encode())
	}
	req, err := http.NewRequestWithContext(made.Context(), s.method, s.url, body)
	if err != nil {
		return nil, err
	}
	req.Header = s.header.Clone()
	req.Header.Set("User-Agent", "Laravel-Go/"+laravel.Version)
	if s.form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	res, err := ssoTransportFor(made.Context()).RoundTrip(req)
	if err != nil {
		return nil, err
	}
	res.Body = &limitedBody{ReadCloser: res.Body, left: ssoBodyLimit}

	return res, nil
}

// limitedBody is a body that fails once more than its limit is read.
type limitedBody struct {
	io.ReadCloser
	left int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.ReadCloser.Read(p)
	b.left -= int64(n)
	if b.left < 0 {
		return n, errSSOBodyTooLarge
	}

	return n, err
}

// ssoCache is the store what's read from providers is kept in.
func (s SSO) ssoCache(ctx context.Context) *cache.Cache {
	if s.Store == "" {
		return nil
	}

	return cache.Named(ctx, s.Store)
}

func (s SSO) cacheGet(ctx context.Context, key string) (string, bool, error) {
	if store := s.ssoCache(ctx); store != nil {
		return store.Get[string](ctx, key)
	}

	return cache.Get[string](ctx, key)
}

func (s SSO) cachePut(ctx context.Context, key, value string, ttl time.Duration) error {
	return s.cachePutValue(ctx, key, value, ttl)
}

func (s SSO) cachePutValue(ctx context.Context, key string, value any, ttl time.Duration) error {
	if store := s.ssoCache(ctx); store != nil {
		return store.Put(ctx, key, value, ttl)
	}

	return cache.Put(ctx, key, value, ttl)
}

func (s SSO) cacheAdd(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if store := s.ssoCache(ctx); store != nil {
		return store.Add(ctx, key, true, ttl)
	}

	return cache.Add(ctx, key, true, ttl)
}

func sha256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))

	return hex.EncodeToString(sum[:])
}

// discover is everything the provider says about itself at the URL. check
// is given the document before it's cached, and refuses one that's no
// use, so a bad answer is asked for again next time rather than kept for
// as long as a good one.
func (s SSO) discover(ctx context.Context, url string, check func(document map[string]any) error) (map[string]any, error) {
	key := "keyring:sso:discovery:" + sha256Hex(url)
	if raw, ok, err := s.cacheGet(ctx, key); err == nil && ok {
		if document, ok := jsonObject([]byte(raw)); ok {
			return document, nil
		}
	}

	var raw string
	var document map[string]any
	err := s.unlessFailed(ctx, url, func() (err error) {
		raw, document, err = s.fetch(ctx, url)
		if err != nil {
			return err
		}

		return check(document)
	})
	if err != nil {
		return nil, err
	}

	return document, s.cachePut(ctx, key, raw, s.CacheFor)
}

// keys are the keys the provider signs with, as published at the URL.
func (s SSO) keys(ctx context.Context, url string) ([]map[string]any, error) {
	if raw, ok, err := s.cacheGet(ctx, keysKey(url)); err == nil && ok {
		if keys, ok := keyList([]byte(raw)); ok {
			return keys, nil
		}
	}

	raw, keys, err := s.fetchKeysUnlessFailed(ctx, url)
	if err != nil {
		return nil, err
	}

	return keys, s.cachePut(ctx, keysKey(url), raw, s.CacheFor)
}

// refreshKeys are the keys read again, past the cache, or nil when they
// were read again too recently to ask once more.
func (s SSO) refreshKeys(ctx context.Context, url string) ([]map[string]any, error) {
	first, err := s.cacheAdd(ctx, "keyring:sso:refetched:"+sha256Hex(url), refetchKeysEvery)
	if err != nil || !first {
		return nil, err
	}

	raw, keys, err := s.fetchKeysUnlessFailed(ctx, url)
	if err != nil {
		return nil, err
	}

	return keys, s.cachePut(ctx, keysKey(url), raw, s.CacheFor)
}

// fetchKeysUnlessFailed is fetchKeys, unless reading the URL failed in the
// last ssoFailureFor.
func (s SSO) fetchKeysUnlessFailed(ctx context.Context, url string) (raw string, keys []map[string]any, err error) {
	err = s.unlessFailed(ctx, url, func() (err error) {
		raw, keys, err = s.fetchKeys(ctx, url)

		return err
	})

	return raw, keys, err
}

// unlessFailed runs read, unless reading the URL failed as unavailable in
// the last ssoFailureFor, which is remembered, so it isn't tried again
// until then. It's remembered as a key that's there or not, whatever its
// value, as the PHP package remembers it, so the packages read each
// other's in a shared store.
func (s SSO) unlessFailed(ctx context.Context, url string, read func() error) error {
	key := "keyring:sso:failed:" + sha256Hex(url)
	var failed bool
	if store := s.ssoCache(ctx); store != nil {
		failed, _ = store.Has(ctx, key)
	} else {
		failed, _ = cache.Has(ctx, key)
	}
	if failed {
		return ssoFailed(SSOUnavailable, "["+url+"] could not be read in the last "+strconv.Itoa(int(ssoFailureFor.Seconds()))+" seconds, so it isn't asked for again yet.")
	}

	err := read()
	if unavailable, ok := errors.AsType[*SSOFailed](err); ok && unavailable.Reason == SSOUnavailable {
		if err := s.cachePutValue(ctx, key, true, ssoFailureFor); err != nil {
			laravel.Report(ctx, err)
		}
	}

	return err
}

func keysKey(url string) string {
	return "keyring:sso:keys:" + sha256Hex(url)
}

// fetch reads a JSON object from the URL, which has to be HTTPS (or plain
// HTTP on this machine).
func (s SSO) fetch(ctx context.Context, url string) (string, map[string]any, error) {
	if !hosts.IsSecure(url, true) {
		return "", nil, ssoFailed(SSOUnavailable, "["+url+"] is not an HTTPS URL.")
	}

	res, err := ssoGet(url).send(ctx)
	if err != nil || !res.Successful() {
		return "", nil, ssoFailed(SSOUnavailable, "["+url+"] could not be read.")
	}

	document, ok := jsonObject(res.Body)
	if !ok {
		return "", nil, ssoFailed(SSOUnavailable, "["+url+"] did not answer with a JSON object.")
	}

	return string(res.Body), document, nil
}

// fetchKeys reads a key set, which has to list at least one key: a
// provider signs with one, so none isn't cached.
func (s SSO) fetchKeys(ctx context.Context, url string) (string, []map[string]any, error) {
	_, document, err := s.fetch(ctx, url)
	if err != nil {
		return "", nil, err
	}

	var keys []map[string]any
	if list, ok := document["keys"].([]any); ok {
		for _, key := range list {
			switch key := key.(type) {
			case map[string]any:
				keys = append(keys, key)
			case []any:
				// An array that isn't an object, which PHP keeps as one
				// and which never verifies anything.
				keys = append(keys, map[string]any{})
			}
		}
	}
	if len(keys) == 0 {
		return "", nil, ssoFailed(SSOUnavailable, "["+url+"] did not list any keys.")
	}

	encoded, err := json.Marshal(keys)
	if err != nil {
		return "", nil, err
	}

	return string(encoded), keys, nil
}

// keyList reads a cached key set back.
func keyList(raw []byte) ([]map[string]any, bool) {
	decoded, err := jose.DecodeJSON(raw, 512)
	list, ok := decoded.([]any)
	if err != nil || !ok {
		return nil, false
	}

	keys := make([]map[string]any, 0, len(list))
	for _, key := range list {
		switch key := key.(type) {
		case map[string]any:
			keys = append(keys, key)
		case []any:
			// What DecodeJSON reads {} and other list-shaped objects as,
			// which never verify anything.
			keys = append(keys, map[string]any{})
		default:
			return nil, false
		}
	}

	return keys, len(keys) > 0
}

// jsonObject reads a body as Laravel's Response::json() does, as an array
// that isn't a list: a JSON object with keys of its own.
func jsonObject(body []byte) (map[string]any, bool) {
	decoded, err := jose.DecodeJSON(body, 512)
	object, ok := decoded.(map[string]any)
	if err != nil || !ok || jose.IsList(decoded) {
		return nil, false
	}

	return object, true
}

// jsonArray reads a body as Laravel's Response::json() does, as any PHP
// array: an object or a list.
func jsonArray(body []byte) (any, bool) {
	decoded, err := jose.DecodeJSON(body, 512)
	if err != nil {
		return nil, false
	}
	switch decoded.(type) {
	case map[string]any, []any:
		return decoded, true
	}

	return nil, false
}

// resolver is how host names are looked up for hosts.IsInward.
func (s SSO) resolver(ctx context.Context) func(host string) []string {
	if s.ResolveHosts != nil {
		return func(host string) []string { return s.ResolveHosts(ctx, host) }
	}

	return hosts.LookUp
}

// phpURLEncode is PHP's urlencode(): everything but letters, digits and
// -_. as %XX, and a space as +.
func phpURLEncode(text string) string {
	const hexDigits = "0123456789ABCDEF"

	var out strings.Builder
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_', c == '.':
			out.WriteByte(c)
		case c == ' ':
			out.WriteByte('+')
		default:
			out.WriteByte('%')
			out.WriteByte(hexDigits[c>>4])
			out.WriteByte(hexDigits[c&15])
		}
	}

	return out.String()
}
