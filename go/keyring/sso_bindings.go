package keyring

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/web"
)

// Tying a callback a provider posts back (response_mode=form_post, as
// Apple sends it) to the browser that started the sign in, without the
// session, as the PHP package's CallbackBindings.
//
// The POST comes from the provider's site, so the browser leaves the
// SameSite=Lax session cookie off it, and the request the state names
// can't be found. So starting such a sign in also gives the browser a
// cookie of its own: a random value, SameSite=None so the POST brings it,
// HttpOnly, Secure, kept to the callback's path, so no other page of the
// application is sent it, and to this host alone. Only its hash is kept,
// in the cache under the state's. Its name ends in part of the state's
// hash, so a browser can have several sign ins going at once.
//
// The POST (ssoHold) is only taken with the cookie the state was started
// with. What it carries is kept in the cache for ssoHoldFor under a
// one-time key, and the browser is sent on with a 303 to the callback's
// URL with that key, a top-level GET that brings the session cookie. There
// (receivedSSO) the key is redeemed once, only with the same cookie, and
// what it held moves into the browser's session, encrypted, under the key:
// a callback the purpose's checks send away first (to confirm it's the
// user, to sign in, or a 429) comes back to the same URL and finds it
// there, and only there. completeSSO takes it from the session for good.
// The callback then finishes as one sent back in the query string does.
// A code an attacker posts from their own sign in carries a state this
// browser's session doesn't have, so it can never finish one here.
//
// The session is never started for the POST: a session cookie sent back
// with it would replace the one the browser holds, and lose the state.

const (
	// ssoHoldFor is how long a held callback waits for the browser to come
	// back for it, which it does at once, following the 303.
	ssoHoldFor = 60 * time.Second
	// ssoResumeKey is the query parameter the 303 names the held callback
	// with.
	ssoResumeKey = "resume"
	// ssoBindingCookie is the binding cookie's name before its prefix and
	// the state's part, unless SSO.Cookie names it.
	ssoBindingCookie = "sso_binding"
	// ssoResumedKey is where redeemed callbacks wait in the session, and
	// ssoResumedMax how many at most.
	ssoResumedKey = "keyring.sso_resumed"
	ssoResumedMax = 5
	// ssoFieldLongest is the longest a posted field may be.
	ssoFieldLongest = 8 * 1024
)

// ssoPostedFields are what a provider posts back that the callback reads,
// and nothing else: Apple's first sign in adds "user".
var ssoPostedFields = []string{"code", "state", "error", "error_description", "iss", "user"}

// postsBack reports whether the provider sends the user back with a POST.
func (p *ssoProvider) postsBack() bool {
	posting, ok := p.IdentityProvider.(PostsBack)

	return ok && posting.PostsBack()
}

// ssoBindingName is the binding cookie's name for a sign in, from its
// state: SSO.Cookie, or sso_binding, and the first 16 hex digits of the
// state's hash, with __Secure- before it where the application is served
// over HTTPS, so a page sent over plain HTTP can't set it. Kept to a path,
// it can't have the __Host- prefix.
func ssoBindingName(cfg *config.Config, settings SSO, state string) string {
	name := settings.Cookie
	if name == "" {
		name = ssoBindingCookie
	}
	if servedSecurely(cfg) {
		name = "__Secure-" + name
	}

	return name + "_" + sha256Hex(state)[:16]
}

// ssoBindingCookieOf is the cookie: SameSite=None, which a browser only
// takes when it's Secure, kept to the callback's path, and with no domain,
// so it's this host's alone, whatever the session cookie's domain. It's
// sent as it is (cookieJar.queueRaw), outside EncryptCookies, which would
// give it the session cookie's domain. A negative lifetime takes it back.
func ssoBindingCookieOf(name, callback, value string, lifetime time.Duration) *http.Cookie {
	path := "/"
	if parsed, err := url.Parse(callback); err == nil && parsed.Path != "" {
		path = parsed.Path
	}
	c := &http.Cookie{Name: name, Value: value, Path: path, Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode}
	if lifetime < 0 {
		c.MaxAge = -1
	} else {
		c.MaxAge = int(lifetime / time.Second)
	}

	return c
}

// rawCookie is the cookie's value as the browser sent it, read from the
// request's Cookie header rather than the cookies the application's
// EncryptCookies decrypted: the binding cookie is sent as it is, a random
// value only whose hash is kept, so there's nothing to hide in it, and it
// has to be host-only, which a cookie the application's settings finish
// can't be.
func rawCookie(r *web.Request, name string) string {
	header := http.Header{"Cookie": r.Header.Values("Cookie")}
	if c, err := (&http.Request{Header: header}).Cookie(name); err == nil {
		return c.Value
	}

	return ""
}

// ssoBound is what's kept under a state's hash until its request would
// expire.
type ssoBound struct {
	Provider    string `json:"provider"`
	RedirectURI string `json:"redirect_uri"`
	Binding     string `json:"binding"`
}

// ssoHeld is a held POST, under its key's hash.
type ssoHeld struct {
	Provider string            `json:"provider"`
	Binding  string            `json:"binding"`
	Fields   map[string]string `json:"fields"`
}

// ssoResumed is a redeemed POST, kept in the session.
type ssoResumed struct {
	Provider  string            `json:"provider"`
	Fields    map[string]string `json:"fields"`
	ExpiresAt int64             `json:"expires_at"`
}

// bindSSO gives the browser the cookie for a sign in it's starting, and
// keeps its hash under the request's state until the request would
// expire. It fails on a request without Keyring's cookie jar.
func (k *Keyring[U]) bindSSO(r *web.Request, request AuthorizationRequest) error {
	jar, ok := r.Context().Value(cookieJarKey{}).(*cookieJar)
	if !ok {
		return errNoCookieJar
	}

	value := ssoSecret()
	lasts := time.Duration(max(1, request.ExpiresAt-unixNow(r))) * time.Second
	bound, err := json.Marshal(ssoBound{Provider: request.Provider, RedirectURI: request.RedirectURI, Binding: sha256Hex(value)})
	if err != nil {
		return err
	}
	if err := cache.Put(r, ssoBindingKey(request.State), string(bound), lasts+time.Second); err != nil {
		return err
	}
	jar.queueRaw(ssoBindingCookieOf(ssoBindingName(config.From(r), k.config.SSO, request.State), request.RedirectURI, value, lasts))

	return nil
}

// ssoHold answers POST /auth/{provider}/callback, the PHP package's
// SingleSignOnController::hold(), without the session or the CSRF check:
// what the provider posted is held for the browser that started the sign
// in, which is sent on to the callback with a 303 and a one-time key. A
// POST without the cookie the sign in was started with is sent on with
// nothing, and fails there. Either way, a state is only held once.
func (k *Keyring[U]) ssoHold(r *web.Request, provider string) *web.Response {
	built, err := k.config.SSO.provider(provider)
	if err != nil {
		return web.Fail(err)
	}
	if !built.postsBack() {
		return web.Abort(http.StatusNotFound)
	}

	to, err := k.holdSSO(r, provider)
	if err != nil {
		return web.Fail(err)
	}

	return web.Redirect(to).WithStatus(http.StatusSeeOther)
}

// HoldSSO takes a callback the provider posted back to a route of the
// application's own, for the browser that started the sign in, and says
// where to send the browser on to with a 303, as the PHP package's
// Keyring::sso()->hold(): the callback's URL with a one-time key, which
// [Keyring.CompleteSSO] at the GET route of the same path then finishes
// with as it would a callback in the query string. A POST without the
// cookie the sign in was started with is sent on with nothing, and fails
// there. Run it without the session, its lock or the CSRF check, as
// Keyring's own POST route is.
func (k *Keyring[U]) HoldSSO(r *web.Request, provider string) (string, error) {
	built, err := k.config.SSO.provider(provider)
	if err != nil {
		return "", err
	}
	if !built.postsBack() {
		return "", fmt.Errorf("keyring: identity provider [%s] sends the user back with a GET, not a POST", provider)
	}

	return k.holdSSO(r, provider)
}

// holdSSO takes what the provider posted, and says where to send the
// browser on to: the callback with the one-time key, or the callback's
// URL with nothing for a POST without the right cookie.
func (k *Keyring[U]) holdSSO(r *web.Request, provider string) (string, error) {
	bare := siteURL(r, r.URL.EscapedPath())

	posted, _ := r.Bind[map[string]any]()
	fields := map[string]string{}
	for _, field := range ssoPostedFields {
		if value, ok := posted[field].(string); ok && value != "" && len(value) <= ssoFieldLongest {
			fields[field] = value
		}
	}
	state := fields["state"]
	if state == "" {
		return bare, nil
	}

	raw, found, err := cache.Pull[string](r, ssoBindingKey(state))
	if err != nil {
		return "", err
	}
	var bound ssoBound
	cookie := rawCookie(r, ssoBindingName(config.From(r), k.config.SSO, state))
	if !found || json.Unmarshal([]byte(raw), &bound) != nil || bound.Provider != provider || bound.RedirectURI == "" ||
		cookie == "" || subtle.ConstantTimeCompare([]byte(bound.Binding), []byte(sha256Hex(cookie))) != 1 {
		return bare, nil
	}

	key := ssoSecret()
	held, err := json.Marshal(ssoHeld{Provider: provider, Binding: bound.Binding, Fields: fields})
	if err != nil {
		return "", err
	}
	if err := cache.Put(r, ssoHeldKey(key), string(held), ssoHoldFor); err != nil {
		return "", err
	}
	separator := "?"
	if strings.Contains(bound.RedirectURI, "?") {
		separator = "&"
	}

	return bound.RedirectURI + separator + ssoResumeKey + "=" + key, nil
}

// receivedSSO is what the provider sent back to the callback: its query
// string, or for one that posts back, what holdSSO took, for the one-time
// key the browser came back with, with the key. Nothing but the key for
// one that isn't this browser's, was used, or expired, or for a callback
// in the query string from a provider that only posts back.
func (k *Keyring[U]) receivedSSO(r *web.Request, provider string) (CallbackQuery, error) {
	query := callbackQuery(r.URL.RawQuery)
	built, err := k.config.SSO.provider(provider)
	if err != nil || !built.postsBack() {
		return query, nil
	}

	received := CallbackQuery{}
	key, _ := query.String(ssoResumeKey)
	if key == "" || len(key) > 64 {
		return received, nil
	}
	received[ssoResumeKey] = key

	fields, err := k.resumedSSO(r, provider, key)
	if err != nil {
		return nil, err
	}
	for name, value := range fields {
		received[name] = value
	}

	return received, nil
}

// resumedSSO is what the key holds: from the session, where an earlier
// visit with the key moved it, or else redeemed from the cache, once,
// within ssoHoldFor, with the cookie the POST brought, which is then taken
// back, and moved into the session. Nothing is written for a key that
// holds nothing.
func (k *Keyring[U]) resumedSSO(r *web.Request, provider, key string) (map[string]string, error) {
	resumed := resumedSSOOf(r)
	if kept, ok := resumed[sha256Hex(key)]; ok {
		if kept.Provider != provider {
			return nil, nil
		}

		return kept.Fields, nil
	}

	raw, found, err := cache.Get[string](r, ssoHeldKey(key))
	if err != nil || !found {
		return nil, err
	}
	var held ssoHeld
	if json.Unmarshal([]byte(raw), &held) != nil || held.Fields["state"] == "" {
		return nil, nil
	}

	name := ssoBindingName(config.From(r), k.config.SSO, held.Fields["state"])
	cookie := rawCookie(r, name)
	if cookie != "" {
		if jar, ok := r.Context().Value(cookieJarKey{}).(*cookieJar); ok {
			jar.queueRaw(ssoBindingCookieOf(name, r.URL.Path, "", -1))
		}
	}

	// Two requests with one key both find it before either forgets it, so
	// the key is claimed first: only one of them goes on.
	claimed, err := cache.Add(r, ssoHeldKey(key)+":claimed", true, ssoHoldFor+time.Second)
	if err != nil || !claimed {
		return nil, err
	}
	if err := cache.Forget(r, ssoHeldKey(key)); err != nil {
		return nil, err
	}
	if held.Provider != provider || cookie == "" || subtle.ConstantTimeCompare([]byte(held.Binding), []byte(sha256Hex(cookie))) != 1 {
		return nil, nil
	}

	resumed[sha256Hex(key)] = ssoResumed{Provider: provider, Fields: held.Fields, ExpiresAt: unixNow(r) + seconds(k.config.SSO.RequestFor)}

	return held.Fields, saveResumedSSO(r, resumed)
}

// forgetResumedSSO takes the callback's held fields out of the session,
// once completeSSO has read them: its state is spent either way.
func forgetResumedSSO(r *web.Request, query CallbackQuery) error {
	key, _ := query.String(ssoResumeKey)
	resumed := resumedSSOOf(r)
	if _, ok := resumed[sha256Hex(key)]; key == "" || !ok {
		return nil
	}
	delete(resumed, sha256Hex(key))

	return saveResumedSSO(r, resumed)
}

// resumedSSOOf is the callbacks redeemed in this session that haven't
// expired, by their key's hash.
func resumedSSOOf(r *web.Request) map[string]ssoResumed {
	resumed := map[string]ssoResumed{}
	if !r.HasSession() {
		return resumed
	}
	payload, ok := r.Session().Value[string](ssoResumedKey)
	if !ok {
		return resumed
	}
	decrypted, err := crypt.DecryptString(r, payload)
	if err != nil || json.Unmarshal([]byte(decrypted), &resumed) != nil {
		return map[string]ssoResumed{}
	}
	now := unixNow(r)
	for hash, kept := range resumed {
		if kept.ExpiresAt < now || kept.Provider == "" {
			delete(resumed, hash)
		}
	}

	return resumed
}

// saveResumedSSO keeps the redeemed callbacks, the newest ssoResumedMax,
// or forgets them all when there are none.
func saveResumedSSO(r *web.Request, resumed map[string]ssoResumed) error {
	if len(resumed) == 0 {
		r.Session().Forget(ssoResumedKey)

		return nil
	}
	if len(resumed) > ssoResumedMax {
		hashes := make([]string, 0, len(resumed))
		for hash := range resumed {
			hashes = append(hashes, hash)
		}
		slices.SortFunc(hashes, func(a, b string) int { return int(resumed[a].ExpiresAt - resumed[b].ExpiresAt) })
		for _, hash := range hashes[:len(hashes)-ssoResumedMax] {
			delete(resumed, hash)
		}
	}

	encoded, err := json.Marshal(resumed)
	if err != nil {
		return err
	}
	encrypted, err := crypt.EncryptString(r, string(encoded))
	if err != nil {
		return err
	}
	r.Session().Put(ssoResumedKey, encrypted)

	return nil
}

func ssoBindingKey(state string) string {
	return "keyring:sso:binding:" + sha256Hex(state)
}

func ssoHeldKey(key string) string {
	return "keyring:sso:held:" + sha256Hex(key)
}

// limitPostedLoginOptions is the keyring-login-options limit on one
// address for a provider's POST, which has no session, so no user.
type limitPostedLoginOptions[U auth.Authenticatable] struct{}

func (limitPostedLoginOptions[U]) Handle(r *web.Request, next web.Next) *web.Response {
	k := From[U](r)
	if k.config.Limits.LoginOptions <= 0 {
		return next(r)
	}

	return throttleRequest[U](r, next, loginOptionsLimiter, nil, []sessionLimit{{key: throttleKey(loginOptionsLimiter, clientIP(r)), max: int64(k.config.Limits.LoginOptions)}})
}

// limitProviderNotifications is the keyring-provider-notifications limit
// on one address, Limits.ProviderNotifications a minute: a provider's
// notifications come from a few of its addresses for every user it has.
type limitProviderNotifications[U auth.Authenticatable] struct{}

func (limitProviderNotifications[U]) Handle(r *web.Request, next web.Next) *web.Response {
	k := From[U](r)
	if k.config.Limits.ProviderNotifications <= 0 {
		return next(r)
	}

	return throttleRequest[U](r, next, providerNotificationsLimiter, nil, []sessionLimit{{key: throttleKey(providerNotificationsLimiter, clientIP(r)), max: int64(k.config.Limits.ProviderNotifications)}})
}
