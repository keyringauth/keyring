# More Identity Providers

- [Introduction](#introduction)
- [Picking a Freshness](#picking-a-freshness)
- [OpenID Connect Providers](#openid-connect-providers)
    - [GitLab](#gitlab)
    - [Slack](#slack)
    - [Twitch](#twitch)
    - [Okta](#okta)
    - [Auth0](#auth0)
    - [Keycloak](#keycloak)
    - [Amazon Cognito](#amazon-cognito)
    - [Salesforce](#salesforce)
- [OAuth 2.0 Providers](#oauth-20-providers)
    - [Registering a Driver](#registering-a-driver)
    - [Discord](#discord)
    - [Bitbucket](#bitbucket)
    - [Facebook](#facebook)
    - [LinkedIn](#linkedin)
    - [Writing Your Own](#writing-your-own)
- [Sign in with Apple](#sign-in-with-apple)
    - [Revoking Tokens](#revoking-tokens)
    - [Apple's Notifications](#apples-notifications)

## Introduction

[Single Sign-On](sso.md) covers Google, Microsoft and GitHub. This page covers the rest. Most providers speak OpenID Connect, so they need only `keyring.OIDCProvider` and a few fields. A provider that only speaks OAuth 2.0 needs a small driver of your own. Apple has a driver of Keyring's own, `keyring.AppleProvider`.

What each provider needs registered with it, its issuer and its freshness are the same as in the [PHP docs](../sso-providers.md), which say what was checked and when. The PHP examples run in the PHP package's test suite. The Go ones on this page are translations: check them against your provider before relying on them.

| Provider | How | `Freshness` |
|---|---|---|
| [GitLab](#gitlab) | `oidc` | `Never` |
| [Slack](#slack) | `oidc` | `Never` |
| [Twitch](#twitch) | `oidc` | `Never` |
| [Okta](#okta) | `oidc` | `Reauthenticate` (the default) |
| [Auth0](#auth0) | `oidc` | `Reauthenticate` (the default) |
| [Keycloak](#keycloak) | `oidc` | `Reauthenticate` (the default) |
| [Amazon Cognito](#amazon-cognito) | `oidc` | `Reauthenticate` with managed login, `Never` with the classic hosted UI |
| [Salesforce](#salesforce) | `oidc` | `Never` |
| [Discord](#discord), [Bitbucket](#bitbucket), [Facebook](#facebook), [LinkedIn](#linkedin) | a driver | `Never` |
| [Apple](#sign-in-with-apple) | `keyring.AppleProvider` | `Never` (the default), or `RoundTrip` |

## Picking a Freshness

A provider's [`Freshness`](sso.md#freshness) says how much a sign in or confirm through it counts toward a fresh verification. `keyring.OIDCProvider` defaults to `Reauthenticate`, which only works with a provider that sends `auth_time` and makes the user sign in again when asked. The [PHP docs](../sso-providers.md#picking-a-freshness) explain how to choose, and how to check the choice, and hold here. A provider that doesn't do both should use `Freshness: keyring.Never`.

## OpenID Connect Providers

Every provider here takes the [callback URL](sso.md#the-callback-url), `https://example.com/auth/{name}/callback`. Keyring asks for `openid`, `email` and `profile` unless `Scopes` says otherwise, and always adds `openid`. The issuer has to match the discovery document exactly, trailing slash included. Keyring requires every ID token to carry the `nonce` it sent.

### GitLab

Add an application in GitLab's settings, with the callback URL as its redirect URI, kept **Confidential**, with the `openid`, `profile` and `email` scopes:

```go
gitlab := keyring.OIDCProvider("gitlab", "https://gitlab.com", os.Getenv("GITLAB_CLIENT_ID"), os.Getenv("GITLAB_CLIENT_SECRET"))
gitlab.Label = "GitLab"
gitlab.Freshness = keyring.Never

cfg.SSO.Providers = append(cfg.SSO.Providers, gitlab)
```

For a self-managed instance, the issuer is the instance's URL. Keep `Never`: GitLab's `auth_time` is when the user last signed in on any device. See the [PHP docs](../sso-providers.md#gitlab).

### Slack

The same shape, with the issuer `https://slack.com` and `Never`. Slack's settings and scopes are in the [PHP docs](../sso-providers.md#slack).

### Twitch

The same shape, with the issuer `https://id.twitch.tv/oauth2` and `Never`. Twitch's claims and scopes are in the [PHP docs](../sso-providers.md#twitch).

### Okta

The same shape, with your Okta issuer, such as `https://example.okta.com` or an authorization server's issuer, and the default `Reauthenticate`. See the [PHP docs](../sso-providers.md#okta) for the issuer to pick, and the note on brokers in [Picking a Freshness](#picking-a-freshness).

### Auth0

The same shape, with your tenant's issuer, such as `https://example.us.auth0.com/` with its trailing slash, and the default `Reauthenticate`. See the [PHP docs](../sso-providers.md#auth0).

### Keycloak

The same shape, with the realm's issuer, such as `https://keycloak.example.com/realms/acme`, and the default `Reauthenticate`. A Keycloak on this machine may use plain HTTP, such as one in Docker on `http://localhost:8080`. See the [PHP docs](../sso-providers.md#keycloak).

### Amazon Cognito

The same shape, with the user pool's issuer, `https://cognito-idp.{region}.amazonaws.com/{pool-id}`: `Reauthenticate` with managed login, `Never` with the classic hosted UI. See the [PHP docs](../sso-providers.md#amazon-cognito).

### Salesforce

The same shape, with `https://login.salesforce.com` (or your My Domain) as the issuer and `Never`. See the [PHP docs](../sso-providers.md#salesforce).

## OAuth 2.0 Providers

A provider without OpenID Connect has no ID token, so a driver reads who signed in from the provider's API with the access token, as Keyring's GitHub driver does. Keyring for Go doesn't export the OAuth 2.0 base its GitHub driver is built on (the PHP package's `OAuth2Provider`), so a driver builds the authorization URL, checks the callback and exchanges the code itself. That's short, as the Discord driver shows. Keyring still makes the state, the PKCE verifier and the nonce, keeps the request in the session, and checks the state when the user comes back, before your driver's `Identify` runs.

Each driver keeps the account's permanent ID as the subject, never a username or an address, and sets `EmailVerified` only when the provider's API says the address is verified.

### Registering a Driver

Register the driver with `SSO.Extend`, then configure a provider with it:

```go
k := keyring.New[models.User](func(cfg *keyring.Config) {
	cfg.Factors.SingleSignOn = true

	cfg.SSO.Extend("discord", func(provider keyring.SSOProvider) (keyring.IdentityProvider, error) {
		return NewDiscord(provider)
	})
	cfg.SSO.Providers = append(cfg.SSO.Providers, keyring.SSOProvider{
		Name:         "discord",
		Driver:       "discord",
		ClientID:     os.Getenv("DISCORD_CLIENT_ID"),
		ClientSecret: os.Getenv("DISCORD_CLIENT_SECRET"),
	})
})
```

`Label`, `Scopes`, `Parameters`, `Freshness` and `TokenEndpointAuthMethod` are there for your driver to read, as are `ClientID` and `ClientSecret`. Keyring checks the name, that the freshness (the config's, else the driver's) is one of the three, and that a driver reporting `Reauthenticate` can reauthenticate; the rest is up to the driver. `Issuer`, `Tenant` and `PrivateEndpoints` belong to the OpenID Connect and Microsoft drivers. The issuer is a constant of the driver: never change it once users have linked accounts, since a link is the pair of the issuer and the subject.

### Discord

In the Discord developer portal, open the application, and add the callback URL as a redirect under **OAuth2**:

```go
package sso

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.laravel.com/httpclient"

	keyring "keyringauth.com/go"
)

// The issuer of every Discord link: never change it once users have linked
// accounts.
const discordIssuer = "https://discord.com"

type Discord struct {
	provider keyring.SSOProvider
}

func NewDiscord(provider keyring.SSOProvider) (*Discord, error) {
	if provider.ClientID == "" {
		return nil, fmt.Errorf("identity provider [%s] needs a client ID", provider.Name)
	}

	return &Discord{provider: provider}, nil
}

func (d *Discord) Name() string {
	return d.provider.Name
}

func (d *Discord) Label() string {
	if d.provider.Label != "" {
		return d.provider.Label
	}

	return "Discord"
}

// Plain OAuth 2.0 can't be asked for a new sign in, nor say when there was
// one.
func (d *Discord) SupportsReauthentication() bool {
	return false
}

func (d *Discord) Freshness() keyring.SSOFreshness {
	return keyring.Never
}

func (d *Discord) AuthorizationURL(_ context.Context, request keyring.AuthorizationRequest) (string, error) {
	scopes := d.provider.Scopes
	if scopes == nil {
		scopes = []string{"identify", "email"}
	}

	query := url.Values{}
	for _, parameter := range d.provider.Parameters {
		query.Set(parameter.Name, parameter.Value)
	}
	// What every request carries, over anything the config says.
	query.Set("response_type", "code")
	query.Set("client_id", d.provider.ClientID)
	query.Set("redirect_uri", request.RedirectURI)
	query.Set("scope", strings.Join(scopes, " "))
	query.Set("state", request.State)
	query.Set("code_challenge", request.CodeChallenge())
	query.Set("code_challenge_method", "S256")

	return "https://discord.com/oauth2/authorize?" + query.Encode(), nil
}

func (d *Discord) Identify(ctx context.Context, request keyring.AuthorizationRequest, query keyring.CallbackQuery) (*keyring.Identity, error) {
	if query.Has("error") {
		if said, _ := query.String("error"); said == "access_denied" {
			return nil, keyring.NewSSOFailed(keyring.SSODenied, "The user declined to sign in with Discord.")
		}

		return nil, keyring.NewSSOFailed(keyring.SSOProviderError, "Discord answered with an error.")
	}
	code, ok := query.String("code")
	if !ok || code == "" {
		return nil, keyring.NewSSOFailed(keyring.SSOInvalidResponse, "The callback from Discord has no code.")
	}

	// The code, exchanged with PKCE, the credentials in the form.
	res, err := discordHTTP().Form(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {request.RedirectURI},
		"code_verifier": {request.CodeVerifier},
		"client_id":     {d.provider.ClientID},
		"client_secret": {d.provider.ClientSecret},
	}).Post(ctx, "https://discord.com/api/oauth2/token")
	if err != nil || !res.Successful() {
		return nil, keyring.NewSSOFailed(keyring.SSOExchangeFailed, "Discord's token endpoint refused the code.")
	}
	var tokens struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if json.Unmarshal(res.Body, &tokens) != nil || tokens.Error != "" || tokens.AccessToken == "" {
		return nil, keyring.NewSSOFailed(keyring.SSOExchangeFailed, "Discord's token endpoint sent no access token.")
	}

	// Who signed in. Never the token in a message.
	res, err = discordHTTP().Token(tokens.AccessToken).Get(ctx, "https://discord.com/api/v10/users/@me")
	if err != nil || !res.Successful() {
		return nil, keyring.NewSSOFailed(keyring.SSOUnavailable, "Discord's API could not be read at [/users/@me].")
	}
	var user map[string]any
	if json.Unmarshal(res.Body, &user) != nil {
		return nil, keyring.NewSSOFailed(keyring.SSOUnavailable, "Discord's API did not answer with JSON at [/users/@me].")
	}

	// The permanent ID, never the username.
	id, _ := user["id"].(string)
	if id == "" {
		return nil, keyring.NewSSOFailed(keyring.SSOUnavailable, "Discord named no account.")
	}

	identity := &keyring.Identity{Request: request, Provider: d.Name(), Issuer: discordIssuer, Subject: id, Claims: user}
	if email, ok := user["email"].(string); ok && email != "" {
		identity.Email = &email
		// "verified", whether Discord has verified it, and only the boolean.
		identity.EmailVerified = user["verified"] == true
	}
	if name, ok := user["global_name"].(string); ok {
		identity.Name = name
	}

	return identity, nil
}

// discordHTTP is a client with short timeouts that follows no redirects, as
// Keyring's own drivers use.
func discordHTTP() *httpclient.Client {
	return httpclient.AcceptJSON().
		ConnectTimeout(5 * time.Second).
		Timeout(10 * time.Second).
		CheckRedirect(func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse })
}
```

`discordHTTP` starts from your application's HTTP client, so any headers, tokens or retries you give that client in `laravel.Options.HTTP` go to Discord too. Keyring's own drivers leave them behind.

Keyring sets the identity's `Provider` and `Request` to the ones it knows whatever the driver says, and refuses one with no issuer or subject.

### Bitbucket

There's no Go driver written for Bitbucket yet. Build one as Discord's is, with the endpoints, scopes and fields the [PHP driver](../sso-providers.md#bitbucket) uses: its subject is the account's `uuid`, and its addresses come from a second API call.

### Facebook

There's no Go driver written for Facebook yet. Build one as Discord's is, with the endpoints and fields the [PHP driver](../sso-providers.md#facebook) uses. Facebook never says whether an address is verified, so `EmailVerified` is always `false`.

### LinkedIn

There's no Go driver written for LinkedIn yet. LinkedIn's OpenID Connect tokens don't carry the `nonce` Keyring requires, so the [PHP driver](../sso-providers.md#linkedin) is an OAuth 2.0 driver that reads the userinfo endpoint. Build one as Discord's is, from what the PHP driver reads.

### Writing Your Own

Any other OAuth 2.0 provider follows the Discord driver's shape. The [PHP checklist](../sso-providers.md#writing-your-own) holds, in Go terms:

1. Send the user to the provider's authorization endpoint with `response_type=code`, the client ID, the request's `RedirectURI`, the scopes, its `State`, and `CodeChallenge()` with `code_challenge_method=S256`. Put the config's `Parameters` first, so they can't replace these.
2. In `Identify`, answer an `error` in the callback with `SSODenied` for `access_denied` and `SSOProviderError` otherwise, and a missing `code` with `SSOInvalidResponse`.
3. Exchange the code with the request's `RedirectURI` and `CodeVerifier`. Send the secret in the way the provider takes it: `BasicAuth` on the client for `client_secret_basic`, each half form-encoded, or the form for `client_secret_post`. Some providers answer a refused code with a `200` and an `error` in the body: read it as a failed exchange.
4. Read the user with an HTTP client that has short timeouts and follows no redirects. Turn any failure into `keyring.NewSSOFailed(keyring.SSOUnavailable, ...)`, without the token in the message.
5. Use the account's permanent ID as the `Subject`: one that never changes and is never reused.
6. Pick one issuer for the provider, such as its website, and never change it.
7. Set `EmailVerified` to `true` only when the provider's API says the address is verified, as a boolean.
8. Answer `false` from `SupportsReauthentication()` and `keyring.Never` from `Freshness()`.
9. Test it with Laravel for Go's HTTP client fake (`httpclienttest`), answering the token endpoint and the API with the bodies from the provider's docs.

`CallbackQuery` is the callback's query string. A provider that posts the user back implements `keyring.PostsBack`, as Keyring's `oidc` driver does with `PostsBack: true` on its `SSOProvider`, and Keyring [holds the `POST`](../sso-providers.md#how-the-callback-comes-back) for the browser that started the sign-in, giving the driver what it held as the `CallbackQuery`.

## Sign in with Apple

`keyring.AppleProvider` signs users in with their Apple Account, as the PHP package's `apple` driver does. Set it up at Apple as the [PHP docs](../sso-providers.md#setting-up-at-apple) describe: a Services ID with the callback URL as a return URL, a key with Sign in with Apple turned on, and your Team ID. Then add the provider:

```go
keyring.AppleProvider("apple", os.Getenv("APPLE_CLIENT_ID"), keyring.AppleKey{
	TeamID:     os.Getenv("APPLE_TEAM_ID"),
	KeyID:      os.Getenv("APPLE_KEY_ID"),
	PrivateKey: os.Getenv("APPLE_PRIVATE_KEY"),
})
```

The Services ID is the client ID. `AppleKey` names the team and the key by field, so the two IDs can't be swapped, and `PrivateKey` is the `.p8` file's path or contents, its line breaks written as `\n` if you like. They're the provider's `TeamID`, `KeyID` and `PrivateKey`. There's no client secret: Keyring signs a new ES256 one with the key for each request, valid for 5 minutes. The key is checked when the provider is built, so a provider with a missing or unreadable key is left off the login page and reported. Printing the provider leaves the key out.

Set the provider's `NotificationAudiences` to your primary App ID's bundle ID, such as `com.example.app`: you register the [notification endpoint](#apples-notifications) on that App ID, and Apple's documentation shows a bundle ID as a notification's `aud`. Without it, only notifications for the Services ID are taken. Empty entries are left out, so an unset environment variable does no harm:

```go
apple := keyring.AppleProvider("apple", os.Getenv("APPLE_CLIENT_ID"), keyring.AppleKey{ /* as above */ })
apple.NotificationAudiences = []string{os.Getenv("APPLE_APP_ID")}
```

Apple's `Issuer` is `https://appleid.apple.com`. Only set it to point the driver at a stand-in for Apple in tests, as the contract suite does, since whoever answers at the issuer is trusted to say who signed in. Outside the `local` and `testing` environments, an `Issuer` other than Apple's stops the provider being built.

Everything else is the PHP package's, as its docs describe:

- Apple sends the user back with a `POST`, which `POST /auth/apple/callback` takes without the session, its lock or the CSRF check, under `Limits.LoginOptions`. It's tied to the browser by a cookie named `sso_binding_` and 16 hex digits of the state's hash (`SSO.Cookie` renames the first part, and `__Secure-` goes before it over HTTPS), `HttpOnly`, `Secure`, `SameSite=None`, kept to the callback's path and to this host. The `POST` sends the browser on with a `303` and a one-time key (`?resume=`), which the same browser redeems once within 60 seconds, and which then waits in its session until `SSO.RequestFor` runs out, so the same URL finishes the sign-in after a confirm or a `429`. Signing out and in again in between ends the session, and the key with it. See [How the Callback Comes Back](../sso-providers.md#how-the-callback-comes-back).
- The `Name` is Apple's on the user's first sign-in only, each part trimmed, and `Claims["user"]` is what Apple posted, unsigned. A user can make Apple send it again by removing your app under **Sign in with Apple** in their Apple Account settings, which sends a [`consent-revoked`](#apples-notifications) that signs them out but keeps the link, so their next sign-in with Apple finds their account again and brings the name. `AuthTime` is Apple's `auth_time`, which its ID tokens carry though Apple doesn't document it. `email_verified` and `is_private_email` are booleans in `Claims`, and a [private relay address](../sso-providers.md#private-relay-addresses) is verified and private. See [What Apple Sends](../sso-providers.md#what-apple-sends).
- Keyring asks for `name` and `email`, without `openid`, sends no PKCE, and takes no `login_hint`.
- The freshness is `Never` by default, since Apple takes neither `prompt=login` nor `max_age`. `RoundTrip` is taken, and `Reauthenticate` refused.
- The refresh token Apple gives at each sign-in is kept on the link, encrypted, and revoked at Apple from the queue whenever the link goes. See [Revoking Tokens](#revoking-tokens).
- Apple's server-to-server notifications go to `POST /auth/apple/notifications`, which you register at Apple. See [Apple's Notifications](#apples-notifications).

To sign people up with Apple from your own routes, start the request with `StartSSO` on a route with Keyring's session middleware (it gives the browser the cookie), and take Apple's `POST` at a route of the callback's path with `HoldSSO`, answered with a `303` to the URL it gives, and `.Without(keyring.SessionlessMiddleware[models.User]()...)`. `CompleteSSO` at the `GET` route finishes it.

### Revoking Tokens

A provider that implements `keyring.TokenRevoker` (`RevokeToken(ctx, refreshToken)`), Apple's driver today, has the refresh token it gives at each sign-in kept as the link's secret, encrypted with your app's key as the PHP package keeps it, and never shown or logged. Whenever the link goes, unlinked, removed with an authenticator change, or unlinked by a password reset or an undone email change, Keyring queues a job that revokes it at the provider's `revocation_endpoint`, with the token still encrypted, once the link is deleted and the transaction it went in commits, so a link whose removal rolls back keeps working. A failure never stops the removal: the job is tried five times, after a minute, 5 minutes, 30 minutes and 2 hours, and then lands in your failed jobs. Revoking a token ends everything the user authorized your app to have at Apple, so a try that runs after the user has linked the same Apple Account again is skipped: it would end the new link's sign-in too. Register it with your worker, which Keyring does with `app.Jobs`, and run `queue:work` unless your queue is `sync`.

Keyring for Go doesn't tidy up after a deleted user, so call `k.RevokeLinks(ctx, user)` from the code that deletes an account: it revokes the user's links' tokens and deletes the links.

### Apple's Notifications

Set the App ID's **Server-to-Server Notification Endpoint** to `https://example.com/auth/apple/notifications`, and its bundle ID in `NotificationAudiences`. Keyring takes Apple's notifications there without the session or the CSRF check, under `Limits.ProviderNotifications` (600 a minute from an address), and only once each: one sent again is answered and acted on no more. Each is a JWT Apple signed, checked against Apple's keys, for your client ID or one of your `NotificationAudiences`, and issued in the last day. If acting on one fails, such as a listener of yours returning an error (one registered with `laravel.Listen` or `laravel.ListenAtDispatch`), it's answered `500` and forgotten, so it's acted on when Apple sends it again. Keyring acts on it outside a transaction, as the Rust crate does, so an ordinary listener runs at once rather than after a commit: what was done before the failure stays done, and the next try does it again (the token stays forgotten, the sessions ended), while the link of a deleted account is only deleted after `ProviderNotified[U]`, so a listener sees it still there and one that fails leaves it for the next try.

It's answered `200` with `{}` when Keyring acted on it, already had, or it's for an account nobody linked; `400` when it fails a check; and `503` when Apple's keys can't be read to check it, or it names a key they were read for in the last minute, or a copy of it is still being acted on, so Apple sends it again later.

- `consent-revoked`: the user stopped using Sign in with Apple with your app, which Apple treats as signing out. Keyring signs them out everywhere, as signing out everywhere else does for every session (the session end reason is `provider_signed_out`, and `SessionsRevoked[U]` is dispatched), and forgets the link's refresh token without revoking it, since Apple already let go. The link stays, so they can sign in with Apple again.
- `account-delete` (which Apple documents as `account-deleted`; Keyring takes both): the user deleted their Apple Account. Keyring signs them out everywhere and deletes the link, without revoking anything, even when it was their only way in, and logs `provider_unlinked`. A user whose only way in was Apple comes back through a [password reset](../protected-changes.md#resetting-the-password) to their address. Apple stops forwarding mail to a relay address when the account is deleted, so a user who hid their address can only come back through you.
- Either one that happened more than a minute before the link was made or last signed in with, by its `event_time` (or when Apple issued it), is about an earlier grant: it leaves the link and its refresh token alone, and ends only the sessions that started more than a minute before it happened, so a late copy never signs out a user who has signed in with Apple again since. The minute allows for Apple's clock and your server's disagreeing: an event made just after a sign-in is never dropped, though one made just before it still signs the user out.
- `email-disabled` and `email-enabled` set the link's `email_forwarding` meta to `false` or `true`, and dispatch `ProviderNotified[U]`, so your app can ask for an address that reaches the user. Keyring's own emails go to the user's address as before: mail to a relay address with forwarding off goes nowhere.
- A notification of another type, or for an account nobody linked, is answered and does nothing.

Each dispatches `ProviderNotified[U]`, with `User`, `AuthenticatorID`, `Name` and `Notification`, a `keyring.ProviderNotification` with `Provider`, `Issuer`, `Subject`, `Type`, `ID`, `Email`, `Event` and `Time` (seconds), `SignsOut()` for the first two types and `Unlinks()` for `account-delete` alone. A driver of your own takes notifications by implementing `keyring.NotificationReceiver`.
