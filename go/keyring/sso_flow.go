package keyring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/crypt"
	"go.laravel.com/web"
)

// The two halves of signing in with an identity provider, as the PHP
// package's Sso::start() and complete(): sending the user there, and
// taking them back. The requests a browser started are kept in its session
// (PendingAuthorizations), encrypted, keyed by state.

const (
	// pendingSSOKey is where a browser's requests are kept, the PHP
	// package's PendingAuthorizations::KEY.
	pendingSSOKey = "keyring.sso"
	// pendingSSOMax is how many a browser keeps at once: each new one past
	// that takes the place of the oldest, so a script can't fill the
	// session by starting sign ins.
	pendingSSOMax = 5
	// ssoLeeway is how many seconds the provider's clock and this server's
	// may disagree by, the PHP package's OidcProvider::LEEWAY.
	ssoLeeway = 60
)

// The purposes of Keyring's own requests.
const (
	ssoLogin   = "login"
	ssoLink    = "link"
	ssoConfirm = "confirm"
)

// SSOStart is what [Keyring.StartSSO] sends the user to a provider with,
// besides the provider, purpose and redirect URI.
type SSOStart struct {
	// Data is anything the application wants back with the callback. It
	// stays on the server.
	Data map[string]any
	// MaxAge asks for a user who signed in at the provider no more than
	// that many seconds before they were sent there, 0 for a new sign in
	// there and then. Only a provider that SupportsReauthentication can be
	// asked.
	MaxAge *int64
	// LoginHint is the account they should sign in with there.
	LoginHint string
}

// StartSSO starts signing in with a provider, as the PHP package's
// Keyring::sso()->start(): the URL to send the user to. The request is
// kept in the session, and redirectURI, which has to be registered with
// the provider exactly as it's given, is where it sends them back to. The
// purpose and start.Data come back with the identity from [Keyring.CompleteSSO].
//
// A provider that posts the user back ([PostsBack], such as Apple) also has
// the browser given a cookie that ties the POST to it, so the route has to
// be one Keyring's cookie jar runs on (AuthenticateSession). Take the POST
// at the redirect URI with [Keyring.HoldSSO], outside the session and the
// CSRF check.
func (k *Keyring[U]) StartSSO(r *web.Request, provider, purpose, redirectURI string, start SSOStart) (string, error) {
	return k.startSSO(r, provider, purpose, redirectURI, start)
}

func (k *Keyring[U]) startSSO(r *web.Request, provider, purpose, redirectURI string, start SSOStart) (string, error) {
	built, err := k.config.SSO.provider(provider)
	if err != nil {
		return "", err
	}
	if start.MaxAge != nil && (*start.MaxAge < 0 || !built.SupportsReauthentication()) {
		return "", fmt.Errorf("keyring: identity provider [%s] can't be asked for a sign in no older than [%d] seconds", provider, *start.MaxAge)
	}

	now := unixNow(r)
	data := start.Data
	if data == nil {
		data = map[string]any{}
	}
	request := AuthorizationRequest{
		Provider: provider, Purpose: purpose, RedirectURI: redirectURI,
		State: ssoSecret(), Nonce: ssoSecret(), CodeVerifier: ssoSecret(),
		ExpiresAt: now + seconds(k.config.SSO.RequestFor), CreatedAt: now,
		Data: data, MaxAge: start.MaxAge,
	}
	if start.LoginHint != "" {
		hint := start.LoginHint
		request.LoginHint = &hint
	}

	// The URL first, so a provider that can't be reached leaves nothing in
	// the session.
	url, err := built.AuthorizationURL(r, request)
	if err != nil {
		return "", err
	}
	if err := putPendingSSO(r, request); err != nil {
		return "", err
	}
	// A provider that posts back has the browser hold a cookie that ties
	// the POST to it (sso_bindings.go), which goes with the response that
	// sends it there.
	if built.postsBack() {
		if err := k.bindSSO(r, request); err != nil {
			return "", err
		}
	}

	return url, nil
}

// CompleteSSO is who the provider sent back, from its callback to the
// redirect URI, as the PHP package's Keyring::sso()->complete(). The
// request the callback's state names is taken from the session first, so
// it's spent whether or not the rest succeeds, and it has to have been
// started for this provider. One started with a MaxAge has to come back
// with an AuthTime within it of when the user was sent there, give or take
// a minute, and not in the future. A failure is an [*SSOFailed].
func (k *Keyring[U]) CompleteSSO(r *web.Request, provider string) (*Identity, error) {
	return k.completeSSO(r, provider)
}

func (k *Keyring[U]) completeSSO(r *web.Request, provider string) (*Identity, error) {
	built, err := k.config.SSO.provider(provider)
	if err != nil {
		return nil, err
	}

	query, err := k.receivedSSO(r, provider)
	if err != nil {
		return nil, err
	}
	var request *AuthorizationRequest
	if state, ok := query.String("state"); ok && state != "" {
		if request, err = pullPendingSSO(r, state); err != nil {
			return nil, err
		}
	}
	if built.postsBack() {
		if err := forgetResumedSSO(r, query); err != nil {
			return nil, err
		}
	}
	if request == nil {
		return nil, ssoFailed(SSOInvalidState, "The callback's state is missing, unknown, already used or expired.")
	}
	if request.Provider != provider {
		return nil, ssoFailed(SSOInvalidState, "The callback for ["+provider+"] has the state of a sign in with ["+request.Provider+"].")
	}

	identity, err := built.identify(r, *request, query)
	if err != nil {
		return nil, err
	}

	if request.MaxAge != nil && !recentEnough(identity.AuthTime, *request, unixNow(r)) {
		if identity.AuthTime == nil {
			return nil, ssoFailed(SSOStaleAuthentication, "["+provider+"] didn't say when the user signed in, which a request with max_age needs. Have it send auth_time in its ID tokens, or set the provider's \"freshness\" to \"never\".")
		}

		return nil, ssoFailed(SSOStaleAuthentication, "["+provider+"] says the user signed in longer ago than the request's max_age.")
	}

	return identity, nil
}

// recentEnough reports whether a sign in at the provider at authTime is no
// more than the request's MaxAge older than the request, and not in the
// future, give or take the clocks' leeway. It's measured from when the
// user was sent there, as max_age is, so however long they take at the
// provider doesn't count against it.
func recentEnough(authTime *int64, request AuthorizationRequest, now int64) bool {
	return authTime != nil &&
		*authTime >= request.CreatedAt-*request.MaxAge-ssoLeeway &&
		*authTime <= now+ssoLeeway
}

// pendingSSO is every request the browser has going, oldest first. One
// that can't be read back is as good as gone.
func pendingSSO(r *web.Request) []AuthorizationRequest {
	payload, ok := r.Session().Value[string](pendingSSOKey)
	if !ok {
		return nil
	}
	decrypted, err := crypt.DecryptString(r, payload)
	if err != nil {
		return nil
	}

	var kept []AuthorizationRequest
	if json.Unmarshal([]byte(decrypted), &kept) != nil {
		return nil
	}

	readable := kept[:0]
	for _, request := range kept {
		if request.State != "" && request.Provider != "" {
			readable = append(readable, request)
		}
	}

	return readable
}

// savePendingSSO keeps the requests, or forgets them all when there are
// none.
func savePendingSSO(r *web.Request, pending []AuthorizationRequest) error {
	if len(pending) == 0 {
		r.Session().Forget(pendingSSOKey)

		return nil
	}

	encoded, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	encrypted, err := crypt.EncryptString(r, string(encoded))
	if err != nil {
		return err
	}
	r.Session().Put(pendingSSOKey, encrypted)

	return nil
}

// putPendingSSO keeps a new request, dropping those that expired and,
// past pendingSSOMax, the oldest.
func putPendingSSO(r *web.Request, request AuthorizationRequest) error {
	now := unixNow(r)
	var pending []AuthorizationRequest
	for _, kept := range pendingSSO(r) {
		if !kept.expired(now) && kept.State != request.State {
			pending = append(pending, kept)
		}
	}
	pending = append(pending, request)
	if len(pending) > pendingSSOMax {
		pending = pending[len(pending)-pendingSSOMax:]
	}

	return savePendingSSO(r, pending)
}

// findPendingSSO is the request the state names, left where it is: to see
// what a callback is for before deciding who may finish it. Nil when
// there's none, or it expired.
func findPendingSSO(r *web.Request, state string) *AuthorizationRequest {
	found := peekPendingSSO(r, state)
	if found == nil || found.expired(unixNow(r)) {
		return nil
	}

	return found
}

// peekPendingSSO is the request the state names, expired or not.
func peekPendingSSO(r *web.Request, state string) *AuthorizationRequest {
	for _, kept := range pendingSSO(r) {
		if kept.State == state {
			return &kept
		}
	}

	return nil
}

// pullPendingSSO takes the request the state names, which is then gone
// whatever the callback goes on to do: a state works once, even when the
// sign in fails. Nil when there's none, or it expired.
//
// Forgetting it clears the session, but where the browser holds the
// session (the cookie driver) an earlier copy still has it, so the state
// is also claimed in the cache until it would have expired, as an
// enrollment's confirm is.
func pullPendingSSO(r *web.Request, state string) (*AuthorizationRequest, error) {
	pending := pendingSSO(r)
	for i, kept := range pending {
		if kept.State != state {
			continue
		}
		if err := savePendingSSO(r, append(pending[:i:i], pending[i+1:]...)); err != nil {
			return nil, err
		}
		if kept.expired(unixNow(r)) {
			return nil, nil
		}
		claimed, err := claimSSOState(r, kept)
		if err != nil || !claimed {
			return nil, err
		}

		return &kept, nil
	}

	return nil, nil
}

// pullExpiredSSO takes the request the state names once it has expired,
// to say where the callback should go now. Nil when there's none, or it
// hasn't expired.
func pullExpiredSSO(r *web.Request, state string) (*AuthorizationRequest, error) {
	pending := pendingSSO(r)
	for i, kept := range pending {
		if kept.State != state {
			continue
		}
		if !kept.expired(unixNow(r)) {
			return nil, nil
		}

		return &kept, savePendingSSO(r, append(pending[:i:i], pending[i+1:]...))
	}

	return nil, nil
}

// claimSSOState claims a request's state once, under the PHP package's
// key, until a second after it would have expired.
func claimSSOState(ctx context.Context, request AuthorizationRequest) (bool, error) {
	sum := sha256.Sum256([]byte(request.State))
	lasts := max(1, request.ExpiresAt-unixNow(ctx)) + 1

	return cache.Add(ctx, "keyring:sso:state:"+hex.EncodeToString(sum[:]), true, time.Duration(lasts)*time.Second)
}
