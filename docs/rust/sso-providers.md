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

- Apple posts to `/auth/apple/callback` without the session, its lock or the CSRF check. A [binding cookie](devices-and-sessions.md) ties the callback to the browser that started it. Set `sso.cookie` to rename the cookie. The `303` redirect carries a one-time `?resume=` key. The same browser must redeem it within 60 seconds (`sso::bindings::HOLD_FOR`). After a confirmation or a `429`, the same URL can finish the request from the session until it expires. See [How the Callback Comes Back](../sso-providers.md#how-the-callback-comes-back). `request_for` sets the request lifetime.
- Apple sends `name` on first approval. Treat `claims["user"]` as unsigned input. Keyring ignores it if it is nested more than four levels deep. `auth_time` comes from the ID token's `auth_time`. Keyring reads `email_verified` and `is_private_email` as booleans. See [What Apple Sends](../sso-providers.md#what-apple-sends) for reauthorization and [private relay addresses](../sso-providers.md#private-relay-addresses).
- Keyring asks for `name` and `email`, without `openid`, sends no PKCE, and takes no `login_hint`.
- The freshness is `Never` by default, or `RoundTrip`, and can't be `Reauthenticate`: Apple takes neither `prompt=login` nor `max_age`.
- The refresh token Apple gives at each sign-in is kept on the link, encrypted, and revoked at Apple from the queue whenever the link goes. See [Revoking Tokens](#revoking-tokens).
- Apple's server-to-server notifications go to `POST /auth/apple/notifications`, which you register at Apple. See [Apple's Notifications](#apples-notifications).

For custom routes, use `sso::start_with_cookie()` and attach the returned cookie to the redirect with `cookie.attach(response)`. `sso::start()` refuses providers that post back. Register both methods at the callback path. On the `POST` route, call `sso::hold(&request, "apple")` and redirect to the returned URL with a `303`. Apply `.without_middleware::<laravel::session::StartSession>()` and `.without_middleware::<laravel::http::middleware::PreventRequestForgery>()` there. Leave off the session lock and any other middleware that reads the session. Call `sso::complete()` on the `GET` route. See [Single Sign-On](differences.md#single-sign-on).

### Revoking Tokens

For providers that implement `IdentityProvider::revokes()`, including Apple, Keyring encrypts the refresh token on the link. Removing the link queues `sso::revocation::RevokeProviderToken` after commit. A rollback keeps the token usable. The token stays encrypted in the queue. A queued job skips revocation if the user has linked the same Apple Account again, since revocation would also cancel the new grant.

Run a queue worker unless you use `sync`. The worker makes up to five attempts, waiting 1 minute, 5 minutes, 30 minutes and 2 hours between them. Permanent account cleanup with `user_deleted()` includes the user's provider links.

A link your application deletes with a query of its own isn't revoked, so remove links through Keyring.

### Apple's Notifications

Set the App ID's **Server-to-Server Notification Endpoint** to `https://example.com/auth/apple/notifications` and add the bundle ID to `notification_audiences`. The endpoint runs without the session or CSRF middleware. `limits.provider_notifications` allows 600 requests a minute per IP address.

Keyring checks Apple's signature and issuer, the client ID or configured audiences, and the issue time within the last day. It handles each notification once. [When a User Leaves](../sso-providers.md#when-a-user-leaves) lists the HTTP responses, retry rules and account recovery options.

A listener can fail the request so Apple retries. Keyring dispatches `ProviderNotified<U>` before deleting the link. A failed listener leaves the link in place. Sessions already ended stay closed.

- `consent-revoked` signs the user out everywhere with reason `provider_signed_out`. Keyring forgets the refresh token and keeps the link for the next sign-in. Keyring dispatches `SessionsRevoked`.
- `account-delete` (also accepted as `account-deleted`) signs the user out and removes the link, even if it was their only sign-in method. Keyring logs `provider_unlinked`. Apple has already revoked access.
- `email-disabled` and `email-enabled` set `email_forwarding` on the link to `false` and `true` respectively. Ask for a reachable address when forwarding stops.
- Keyring acknowledges unknown event types and unlinked accounts without changing anything.

For a sign-out or deletion, Keyring compares `event_time` with the later of the link's creation and its last use. If the event has no timestamp, it uses the notification's issue time. An event more than a minute before that latest grant belongs to an earlier grant. Keyring keeps the link and its refresh token, and ends only sessions that started more than a minute before the event. It skips `ProviderNotified` in this case. The minute allows for clock differences.

For a current, recognized event on a linked account, `events::ProviderNotified<U>` carries `user`, `authenticator` and `notification`. The `sso::ProviderNotification` fields are `provider`, `issuer`, `subject`, `kind`, `id`, `email`, `event` and `time`. `signs_out()` covers both sign-out events. `unlinks()` covers only account deletion.
