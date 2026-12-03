package keyring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/httpclient"

	"github.com/keyringphp/keyring/go/keyring/hosts"
	"github.com/keyringphp/keyring/go/keyring/jose"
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

// refetchKeysEvery is how often a provider's keys may be read again past
// the cache, the PHP package's Metadata::REFETCH_EVERY.
const refetchKeysEvery = 60 * time.Second

// ssoHTTP is how Keyring calls a provider, as the PHP package's
// Metadata::http(): briefly, asking for JSON, and only the URL it was
// given. A redirect isn't followed, so a provider's endpoint can't hand
// the request, and what's in it, to somewhere else.
func ssoHTTP() *httpclient.Client {
	return httpclient.AcceptJSON().
		ConnectTimeout(5 * time.Second).
		Timeout(10 * time.Second).
		CheckRedirect(func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse })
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

	raw, document, err := s.fetch(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := check(document); err != nil {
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

	raw, keys, err := s.fetchKeys(ctx, url)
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

	raw, keys, err := s.fetchKeys(ctx, url)
	if err != nil {
		return nil, err
	}

	return keys, s.cachePut(ctx, keysKey(url), raw, s.CacheFor)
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

	res, err := ssoHTTP().Get(ctx, url)
	if err != nil || res.Status >= 400 {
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
