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

[Single Sign-On](sso.md) covers Google, Microsoft and GitHub. This page covers the rest. Most providers speak OpenID Connect, so they need only `SsoProvider::oidc()` and a few fields. A provider that only speaks OAuth 2.0 needs a small driver of your own, built on `OAuth2`, as Keyring's GitHub driver is. Apple has a driver of Keyring's own, `SsoProvider::apple()`.

What each provider needs registered with it, its issuer and its freshness are the same as in the [PHP docs](../sso-providers.md), which say what was checked and when. The PHP examples run in the PHP package's test suite. The Rust ones on this page are translations, apart from the Discord driver's shape, which the crate's own tests use: check them against your provider before relying on them.

| Provider | How | `freshness` |
|---|---|---|
| [GitLab](#gitlab) | `oidc` | `Never` |
| [Slack](#slack) | `oidc` | `Never` |
| [Twitch](#twitch) | `oidc` | `Never` |
| [Okta](#okta) | `oidc` | `Reauthenticate` (the default) |
| [Auth0](#auth0) | `oidc` | `Reauthenticate` (the default) |
| [Keycloak](#keycloak) | `oidc` | `Reauthenticate` (the default) |
| [Amazon Cognito](#amazon-cognito) | `oidc` | `Reauthenticate` with managed login, `Never` with the classic hosted UI |
| [Salesforce](#salesforce) | `oidc` | `Never` |
| [Discord](#discord), [Bitbucket](#bitbucket), [Facebook](#facebook), [LinkedIn](#linkedin) | a driver | `Never` (the default for `IdentityProvider`) |
| [Apple](#sign-in-with-apple) | `SsoProvider::apple()` | `Never` (the default) or `RoundTrip`, never `Reauthenticate` |

## Picking a Freshness

A provider's [`freshness`](sso.md#freshness) says how much a sign in or confirm through it counts toward a fresh verification. `SsoProvider::oidc()` defaults to `Reauthenticate`, which only works with a provider that sends `auth_time` and makes the user sign in again when asked. The [PHP docs](../sso-providers.md#picking-a-freshness) explain how to choose, and how to check the choice, and hold here. A provider that doesn't do both should use `freshness: Some(SsoFreshness::Never)`.

## OpenID Connect Providers

Every provider here takes the [callback URL](sso.md#the-callback-url), `https://example.com/auth/{name}/callback`. Keyring asks for `openid`, `email` and `profile` unless `scopes` says otherwise, and always adds `openid`. The issuer has to match the discovery document exactly, trailing slash included. Keyring requires every ID token to carry the `nonce` it sent.

### GitLab

Add an application in GitLab's settings, with the callback URL as its redirect URI, kept **Confidential**, with the `openid`, `profile` and `email` scopes:

```rust
use laravel_keyring::sso::{SsoFreshness, SsoProvider};

SsoProvider {
    label: Some("GitLab".into()),
    freshness: Some(SsoFreshness::Never),
    ..SsoProvider::oidc(
        "gitlab",
        "https://gitlab.com",
        env.get::<String>("GITLAB_CLIENT_ID").unwrap_or_default(),
        env.get::<String>("GITLAB_CLIENT_SECRET"),
    )
}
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

A provider without OpenID Connect has no ID token, so a driver reads who signed in from the provider's API with the access token, as Keyring's GitHub driver does. `OAuth2` handles the state, PKCE, the code exchange and client authentication. The driver supplies the endpoints and scopes, and turns the tokens into an `Identity`. Its freshness is `Never` unless the config says otherwise, since `IdentityProvider`'s defaults say it can't be asked for a new sign in.

Each driver keeps the account's permanent ID as the subject, never a username or an address, and sets `email_verified` only when the provider's API says the address is verified.

### Registering a Driver

Register the driver with `sso.extend()`, then configure a provider with it:

```rust
use laravel_keyring::KeyringConfig;
use laravel_keyring::sso::SsoProvider;

laravel::Application::configure().with_config(|config, env| {
    let sso = &mut config.section_mut::<KeyringConfig>().sso;

    sso.extend("discord", Discord::new);
    sso.providers.push(SsoProvider::custom(
        "discord",
        "discord",
        env.get::<String>("DISCORD_CLIENT_ID").unwrap_or_default(),
        env.get::<String>("DISCORD_CLIENT_SECRET"),
    ));
});
```

`label`, `scopes`, `parameters`, `freshness` and `token_endpoint_auth_method` work with an OAuth 2.0 driver, as do `client_id` and `client_secret`. `issuer`, `tenant` and `private_endpoints` belong to the OpenID Connect and Microsoft drivers. The issuer is a constant of the driver: never change it once users have linked accounts, since a link is the pair of the issuer and the subject.

### Discord

In the Discord developer portal, open the application, and add the callback URL as a redirect under **OAuth2**:

```rust
use laravel_keyring::sso::{
    self, AuthorizationRequest, Identity, IdentityProvider, OAuth2, SsoFailed, SsoFailure,
    SsoProvider,
};
use serde_json::{Map, Value};

pub struct Discord {
    oauth: OAuth2,
}

impl Discord {
    pub fn new(provider: &SsoProvider) -> laravel::Result<Self> {
        Ok(Self {
            oauth: OAuth2::new(provider)?
                .default_scopes(["identify", "email"])
                .default_label("Discord"),
        })
    }
}

impl IdentityProvider for Discord {
    fn name(&self) -> &str {
        self.oauth.name()
    }

    fn label(&self) -> String {
        self.oauth.label()
    }

    async fn authorization_url(&self, request: &AuthorizationRequest) -> laravel::Result<String> {
        Ok(self.oauth.authorization_url(
            "https://discord.com/oauth2/authorize",
            self.oauth.authorization_parameters(request),
        ))
    }

    async fn identify(
        &self,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        // Checks the callback, then exchanges its code with PKCE.
        let tokens = self
            .oauth
            .tokens("https://discord.com/api/oauth2/token", request, query)
            .await?;

        let user = self
            .oauth
            .read_api(
                sso::http()
                    .get("https://discord.com/api/v10/users/@me")
                    .token(tokens.access_token()),
                "/users/@me",
            )
            .await?;

        // The permanent ID, never the username.
        let Some(id) = user.get("id").and_then(Value::as_str) else {
            return Err(SsoFailed::because(SsoFailure::Unavailable, "Discord named no account.").into());
        };
        let email = user.get("email").and_then(Value::as_str).map(str::to_owned);

        Ok(Identity {
            // "verified", whether Discord has verified it, and only the boolean.
            email_verified: email.is_some() && user.get("verified") == Some(&Value::Bool(true)),
            email,
            ..Identity::new(request, self.name(), "https://discord.com", id)
        })
    }
}
```

`read_api()` turns a failed request, an error status or an answer that isn't JSON into `SsoFailure::Unavailable`, naming only what you pass it, so keep the token out of that.

### Bitbucket

There's no Rust driver written for Bitbucket yet. Build one as Discord's is, with the endpoints, scopes and fields the [PHP driver](../sso-providers.md#bitbucket) uses: its subject is the account's `uuid`, and its addresses come from a second API call.

### Facebook

There's no Rust driver written for Facebook yet. Build one as Discord's is, with the endpoints and fields the [PHP driver](../sso-providers.md#facebook) uses. Facebook never says whether an address is verified, so `email_verified` is always `false`.

### LinkedIn

There's no Rust driver written for LinkedIn yet. LinkedIn's OpenID Connect tokens don't carry the `nonce` Keyring requires, so the [PHP driver](../sso-providers.md#linkedin) is an OAuth 2.0 driver that reads the userinfo endpoint. Build one as Discord's is, from what the PHP driver reads.

### Writing Your Own

Any other OAuth 2.0 provider follows the Discord driver's shape. The [PHP checklist](../sso-providers.md#writing-your-own) holds, in Rust terms:

1. Pass the provider's endpoints to `authorization_url()` and `tokens()`, and its scopes and label to `default_scopes()` and `default_label()`.
2. For a provider that only takes the secret in the form, set `token_endpoint_auth_method` to `client_secret_post`. To accept another method, list it with `with_auth_methods()` and call `exchange_with()` yourself.
3. Read the user with `read_api()` and `sso::http()`, which has short timeouts and follows no redirects. Turn any other failure into `SsoFailed::because(SsoFailure::Unavailable, ...)`, without the token in the message.
4. Use the account's permanent ID as the `subject`: one that never changes and is never reused.
5. Pick one issuer for the provider, such as its website, and never change it.
6. Set `email_verified` to `true` only when the provider's API says the address is verified, as a boolean.
7. Leave `freshness()` and `supports_reauthentication()` at their defaults.
8. A refused code answered with a `200` and an `error` in the body is already read as a failed exchange by `OAuth2`.
9. Test it with Laravel for Rust's HTTP client fake, answering the token endpoint and the API with the bodies from the provider's docs.

`OAuth2` reads the callback from the query string. For a provider that posts it back (`response_mode=form_post`), build it with `form_post()` and have `IdentityProvider::posts_back()` return `true`, as the Apple driver does, and Keyring [holds the `POST`](../sso-providers.md#how-the-callback-comes-back) for the browser that started the sign-in.

## Sign in with Apple

`SsoProvider::apple()` signs users in with their Apple Account, as the PHP package's `apple` driver does. Set it up at Apple as the [PHP docs](../sso-providers.md#setting-up-at-apple) describe: a Services ID with the callback URL as a return URL, a key with Sign in with Apple turned on, and your Team ID. Then add the provider:

```rust
use laravel_keyring::sso::{AppleKey, SsoProvider};

SsoProvider::apple(
    "apple",
    env.get::<String>("APPLE_CLIENT_ID").unwrap_or_default(),
    AppleKey {
        team_id: env.get::<String>("APPLE_TEAM_ID").unwrap_or_default(),
        key_id: env.get::<String>("APPLE_KEY_ID").unwrap_or_default(),
        private_key: env.get::<String>("APPLE_PRIVATE_KEY").unwrap_or_default(),
    },
)
```

Apple sends its [notifications](#apples-notifications) for the primary App ID you register the endpoint on, so add its bundle ID to the provider's `options` as `notification_audiences`. An entry that's `null` or empty, such as an environment variable that isn't set, is left out, and anything but a list of strings stops the provider being built:

```rust
let mut apple = SsoProvider::apple("apple", client_id, key);
apple.options.insert(
    "notification_audiences".to_owned(),
    serde_json::json!([env.get::<String>("APPLE_APP_ID").unwrap_or_default()]),
);
```

The Services ID is the client ID. `AppleKey` names the team and the key by field, so the two IDs can't be swapped, and `private_key` is the `.p8` file's path or contents, its line breaks written as `\n` if you like. They're kept in the provider's `options` under `team_id`, `key_id` and `private_key`, and printing the key leaves it out. There's no client secret: Keyring signs a new ES256 one with the key for each request to Apple, valid for 5 minutes (`sso::Apple::SECRET_FOR`). The key is checked when the provider is built, so a provider with a missing or unreadable key is left off the login page and logged.

Leave the entry's `issuer` unset: it's Apple's, `https://appleid.apple.com` (`sso::Apple::ISSUER`). Setting it only points the driver at a stand-in for Apple in tests, as the contract suite does, since whoever answers at the issuer is trusted to say who signed in. Outside the `local` and `testing` environments, an `issuer` other than Apple's stops the provider being built.

Everything else is the PHP package's, as its docs describe:

- Apple sends the user back with a `POST`, which `POST /auth/{provider}/callback` takes without the session, its lock or the CSRF check. It's tied to the browser by a cookie named `sso_binding_` and 16 hex digits of the state's hash (`sso.cookie` renames the first part, and `__Secure-` goes before it over HTTPS), `HttpOnly`, `Secure`, `SameSite=None` and kept to the callback's path and this host. The `POST` sends the browser on with a `303` and a one-time key (`?resume=`), which the same browser redeems once within 60 seconds (`sso::bindings::HOLD_FOR`), and which then waits in its session, so the same URL finishes the sign-in after a confirm or a `429`, until `request_for` runs out. A sign-in in between forgets it, as it forgets every link or confirm in progress. See [How the Callback Comes Back](../sso-providers.md#how-the-callback-comes-back).
- The `name` is Apple's on the user's first sign-in only, and `claims` gain its `user`, unless it's nested more than four levels deep. `auth_time` is the ID token's, which Apple's tokens carry though Apple doesn't document it. A user can make Apple ask for their name again by removing your app in their Apple Account settings: the `consent-revoked` that sends signs them out but keeps the link, so their next sign-in finds their account and brings the name. `email_verified` and `is_private_email` are booleans in `claims`, and a [private relay address](../sso-providers.md#private-relay-addresses) is verified and private. See [What Apple Sends](../sso-providers.md#what-apple-sends).
- Keyring asks for `name` and `email`, without `openid`, sends no PKCE, and takes no `login_hint`.
- The freshness is `Never` by default, or `RoundTrip`, and can't be `Reauthenticate`: Apple takes neither `prompt=login` nor `max_age`.
- The refresh token Apple gives at each sign-in is kept on the link, encrypted, and revoked at Apple from the queue whenever the link goes. See [Revoking Tokens](#revoking-tokens).
- Apple's server-to-server notifications go to `POST /auth/apple/notifications`, which you register at Apple. See [Apple's Notifications](#apples-notifications).

To sign people up with Apple from your own routes, start the request with `sso::start_with_cookie()` rather than `sso::start()`, which refuses a provider that posts back, and send the cookie it gives back with your redirect: `cookie.attach(response)`. Laravel for Rust has no queue of cookies for the next response that Keyring can reach, so it can't give the browser the cookie itself. Then take Apple's `POST` at a route of the callback's path with `sso::hold(&request, "apple")`, answered with a `303` to the URL it gives, with `.without_middleware::<laravel::session::StartSession>()` and `.without_middleware::<laravel::http::middleware::PreventRequestForgery>()`, and the session lock's and any other middleware that reads the session left off too. `sso::complete()` in your `GET` route redeems the key itself. See [Single Sign-On](differences.md#single-sign-on).

### Revoking Tokens

A provider that revokes tokens (`IdentityProvider::revokes()`), Apple's driver today, has the refresh token it gives at each sign-in kept as the link's `secret`, encrypted with your application's key as the PHP package keeps it, and never shown or logged. Whenever Keyring removes the link, unlinked or removed from the user's settings, unlinked by a password reset, or with the account in `user_deleted()`, it queues `sso::revocation::RevokeProviderToken`, which revokes it at the provider, with the token still encrypted in the queue. It's queued once the link's removal commits, and a failure never stops the removal: the job is tried five times, after a minute, 5 minutes, 30 minutes and 2 hours. Run a queue worker unless your queue connection is `sync`. Revoking a token ends everything the user authorized your application to have at Apple, so a try that runs after the user has linked the same Apple Account again is skipped: `RevokeProviderToken` carries the link's `credential_id` for that.

A link your application deletes with a query of its own isn't revoked, so remove links through Keyring.

### Apple's Notifications

Set the App ID's **Server-to-Server Notification Endpoint** to `https://example.com/auth/apple/notifications`. Keyring takes Apple's notifications there without the session or the CSRF check, under `limits.provider_notifications` (600 a minute from an address), and only once each: one sent again is answered and acted on no more. A copy that comes while the first is still being acted on is answered `503`, and one whose work fails, such as a listener of yours, is forgotten, so Apple's next try acts on it. Each is a JWT Apple signed, checked against Apple's keys, for your client ID or one of your `notification_audiences`, and issued in the last day. One acted on, already acted on, or for an account nobody linked is answered `200` with `{}`, a refused one `400`, and one that can't be checked because Apple's keys can't be read, or it names a key they were read for in the last minute, or whose copy is still being acted on, `503`, so Apple sends it again.

- `consent-revoked`: the user stopped using Sign in with Apple with your application, which Apple treats as signing out. Keyring signs them out everywhere, as `Sessions::sign_out_everywhere()` does, with the reason `provider_signed_out`, dispatches `SessionsRevoked`, and forgets the link's refresh token without revoking it. The link stays, so they can sign in with Apple again.
- `account-delete` (or `account-deleted`, as Apple documents it): Keyring signs them out everywhere the same way and deletes the link, without revoking anything, even if it was their only way in, and logs `provider_unlinked`. They come back through a [password reset](../protected-changes.md#resetting-the-password) to their address, but Apple stops forwarding to a relay address when the account is deleted, so a user who hid their address can only come back through you.
- Either leaves the user and the link alone when the event happened more than a minute (`sso::LEEWAY`) before the link was made or last signed in with, by its `event_time` (milliseconds or seconds), or when that's missing, when Apple issued it, so a late copy never signs out a user who has signed in with Apple again since: it leaves the link and its refresh token alone, and ends only the sessions that started more than a minute before it happened. The minute allows for Apple's clock and your server's disagreeing: an event made just after a sign-in is never dropped, though one made just before it still signs the user out. Signing out ends every session of the user's, whatever they signed in with, since Keyring doesn't note which sign-in method started a session.
- `email-disabled` and `email-enabled` set the link's `email_forwarding` meta to `false` or `true`, and dispatch `ProviderNotified<U>`, so your application can ask for an address that reaches the user. Keyring's own emails go to the user's address as before: mail to a relay address with forwarding off goes nowhere.
- A notification of another type, or for an account nobody linked, is answered and does nothing.

`events::ProviderNotified<U>` has `user`, `authenticator` and `notification`, an `sso::ProviderNotification` with `provider`, `issuer`, `subject`, `kind`, `id`, `email`, `event` and `time`, with `signs_out()` for `consent-revoked` and `account-delete`, and `unlinks()` for `account-delete` alone. See [When a User Leaves](../sso-providers.md#when-a-user-leaves) for the rest.
