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
    - [Setting Up at Apple](#setting-up-at-apple)
    - [The Config](#the-config)
    - [How the Callback Comes Back](#how-the-callback-comes-back)
    - [What Apple Sends](#what-apple-sends)
    - [Private Relay Addresses](#private-relay-addresses)
    - [Freshness](#freshness)
    - [When a User Leaves](#when-a-user-leaves)

## Introduction

[Single Sign-On](sso.md) covers Google, Microsoft, and GitHub. This page covers the rest. Most providers speak OpenID Connect, so they need only the `oidc` driver and a few lines of config. A provider that only speaks OAuth 2.0 needs a small driver of your own, built on `OAuth2Provider`, as Keyring's GitHub driver is. Apple has a driver of Keyring's own, `apple`.

The endpoints, scopes, and claims here were checked against each provider's documentation on 27 November 2026, and each example runs in Keyring's test suite against a fake of the provider. Nobody here has signed in at most of these providers for real, and providers change things, so check anything the section marks as unconfirmed against their current docs.

| Provider | How | `freshness` |
|---|---|---|
| [GitLab](#gitlab) | `oidc` | `never` |
| [Slack](#slack) | `oidc` | `never` |
| [Twitch](#twitch) | `oidc` | `never` |
| [Okta](#okta) | `oidc` | `reauthenticate` (the default) |
| [Auth0](#auth0) | `oidc` | `reauthenticate` (the default) |
| [Keycloak](#keycloak) | `oidc` | `reauthenticate` (the default) |
| [Amazon Cognito](#amazon-cognito) | `oidc` | `reauthenticate` with managed login, `never` with the classic hosted UI |
| [Salesforce](#salesforce) | `oidc` | `never` |
| [Discord](#discord), [Bitbucket](#bitbucket), [Facebook](#facebook), [LinkedIn](#linkedin) | a driver | `never` (the default for `OAuth2Provider`) |
| [Apple](#sign-in-with-apple) | `apple` | `never` (`round_trip` is taken too, `reauthenticate` isn't) |

## Picking a Freshness

A provider's [`freshness`](sso.md#freshness) says how much a sign in or confirm through it counts toward `keyring.fresh`. The `oidc` driver defaults to `reauthenticate`, which works only with a provider that does both of these:

- It sends `auth_time`, when the user last signed in there, in its ID tokens. Keyring asks for it with the `claims` parameter when discovery lists `claims_parameter_supported`. Otherwise the provider has to send it unasked, or at least for `max_age`.
- It makes the user sign in again when a confirm asks, with `prompt=login` and `max_age=0`, and sends an `auth_time` from then.

A provider that doesn't do both of these should use `'freshness' => 'never'`. With `reauthenticate`, no sign in is fresh and the confirm page offers a link that always fails with `StaleAuthentication`. Only opt a provider into `round_trip` after reading [what that gives away](sso.md#freshness).

A broker, such as Okta, Auth0, Keycloak, or Cognito, also needs the user to type their credentials at the broker itself. When users sign in through a federated connection, the upstream provider may let them straight through on its own session, and the broker still stamps a new `auth_time`. So keep `reauthenticate` for a broker only when every user signs in with the broker's own credentials, or when every upstream connection makes the user sign in again. Otherwise use `never`.

Check the choice before you rely on it. Sign in through the provider, wait a few minutes, sign out of your app, and sign in through the provider again. If the second ID token's `auth_time` is the same as the first, the provider counts the old session, as it should. If it moved, the provider stamps sign ins it let straight through as new ones, so don't trust it with `reauthenticate`. Then check that a `keyring.fresh` page asks for a sign in again at the provider, and at any upstream one.

## OpenID Connect Providers

Every provider here takes the [callback URL](sso.md#the-callback-url), `https://example.com/auth/{provider}/callback`, with the provider's key in `sso.providers` in place of `{provider}`. Keyring asks for `openid`, `email`, and `profile` unless the config's `scopes` says otherwise, and always adds `openid`. The issuer has to match the discovery document exactly, trailing slash included.

Keyring requires every ID token to carry the `nonce` it sent. That's why LinkedIn has its own driver, [below](#linkedin).

### GitLab

In GitLab, add an application under **Applications** in your user or group settings. Set its redirect URI to the callback URL, keep it **Confidential**, and tick the `openid`, `profile`, and `email` scopes:

```php
'gitlab' => [
    'driver' => 'oidc',
    'name' => 'GitLab',
    'issuer' => 'https://gitlab.com',
    'freshness' => 'never',
    'client_id' => env('GITLAB_CLIENT_ID'),
    'client_secret' => env('GITLAB_CLIENT_SECRET'),
],
```

For a self-managed instance, the issuer is the instance's URL, such as `https://gitlab.example.com`. The subject is the user's numeric ID. GitLab only sends `email` and `email_verified` with the `email` scope, or when the user has a public address.

Keep `'freshness' => 'never'`. GitLab's `auth_time` is when the user last signed in on any device, not in this browser, so `reauthenticate` can't be trusted for sign ins. A confirm would be sound in principle, but it wasn't tried against GitLab.com.

### Slack

Create a Slack app, and under **OAuth & Permissions** add the callback URL as a redirect URL. Slack expects HTTPS redirect URLs, so you may need a tunnel while developing. The client ID and secret come from **Basic Information**:

```php
'slack' => [
    'driver' => 'oidc',
    'name' => 'Slack',
    'issuer' => 'https://slack.com',
    'client_id' => env('SLACK_CLIENT_ID'),
    'client_secret' => env('SLACK_CLIENT_SECRET'),
    'freshness' => 'never',
],
```

Slack's token endpoint, `openid.connect.token`, is part of its Web API, so it answers `"ok": true` beside the tokens. A refused code comes back as a `200` with `"ok": false, "error": "invalid_code"`. Keyring reads both correctly: the extra field is ignored, and the error is a failed exchange.

The subject is the Slack user ID, such as `U0R7JM`, which Slack says is unique across workspaces. The workspace is in the `https://slack.com/team_id` claim, which a [custom driver](sso.md#custom-drivers) can check. Users in an Enterprise organisation get a new ID when their workspace joins it, so they link Slack again. To skip the workspace picker, add `'parameters' => ['team' => 'T0123ABC456']`.

Slack doesn't document `prompt=login` or `max_age`, so a confirm can't make anyone sign in again. It would fail with `StaleAuthentication` for anyone still signed in at Slack. Hence `'freshness' => 'never'`.

### Twitch

Register an application in the Twitch developer console, with the callback URL as its OAuth redirect URL, as a **Confidential** client:

```php
'twitch' => [
    'driver' => 'oidc',
    'name' => 'Twitch',
    'issuer' => 'https://id.twitch.tv/oauth2',
    'client_id' => env('TWITCH_CLIENT_ID'),
    'client_secret' => env('TWITCH_CLIENT_SECRET'),
    'scopes' => ['openid', 'user:read:email'],
    'parameters' => ['claims' => '{"id_token":{"email":null,"email_verified":null}}'],
    'freshness' => 'never',
],
```

Twitch has no `email` or `profile` scope. Its ID token carries the address only when the request asks for it with the `claims` parameter and the `user:read:email` scope, as above. It leaves `email_verified` out for an unverified address, which Keyring reads as unverified. The subject is the Twitch user ID, which stays the same when the user changes their login name.

Twitch's discovery lists only `client_secret_post`, so Keyring sends the secret in the form without being told. Twitch doesn't document `prompt=login` or `max_age`, and doesn't list `auth_time`, so the freshness is `never`.

### Okta

In the Okta admin console, create an app integration under **Applications**: **OIDC - OpenID Connect**, **Web Application**, with the authorization code grant, and the callback URL as a sign-in redirect URI:

```php
'okta' => [
    'driver' => 'oidc',
    'name' => 'Okta',
    'issuer' => 'https://example.okta.com',
    'client_id' => env('OKTA_CLIENT_ID'),
    'client_secret' => env('OKTA_CLIENT_SECRET'),
],
```

That's the org authorization server. A custom authorization server's issuer has its path too, such as `https://example.okta.com/oauth2/default`. Check the issuer under **Security**, **API**, and use it as written. Users of one server and another are different accounts, since the issuer is part of who they are.

The subject is the Okta user's ID (`00u...`). Okta puts `auth_time` in every ID token and takes `prompt=login` and `max_age`, so the default `reauthenticate` works for users who sign in with Okta's own credentials. Through a federated connection, Okta may let them through on the upstream session and stamp a new `auth_time`. So use `never` unless every such connection forces a new sign in, as [Picking a Freshness](#picking-a-freshness) says.

### Auth0

In the Auth0 dashboard, create a **Regular Web Application**, and add the callback URL to its **Allowed Callback URLs**:

```php
'auth0' => [
    'driver' => 'oidc',
    'name' => 'Auth0',
    'issuer' => 'https://example.us.auth0.com/',
    'client_id' => env('AUTH0_CLIENT_ID'),
    'client_secret' => env('AUTH0_CLIENT_SECRET'),
],
```

Auth0's issuer ends in a slash, and Keyring refuses the discovery document without it. With a custom domain, the issuer is that domain, such as `https://login.example.com/`. Under **Advanced Settings**, **OAuth**, the **JSON Web Token Signature Algorithm** has to be `RS256` or `PS256`, since Keyring never checks a token against a shared secret.

The subject names the connection the user signed in with, such as `auth0|64f1...` or `google-oauth2|1098...`. The same person through two connections is two accounts, unless you link them in Auth0. `email_verified` is whatever the connection says.

Auth0 takes `prompt=login` and `max_age`, and sends `auth_time` for them, so a confirm works with the default `reauthenticate`. Its discovery doesn't list `claims_parameter_supported`, so Keyring can't ask for `auth_time` on an ordinary sign in. If your tenant's ID tokens leave it out, no sign in through Auth0 is fresh.

That holds for database connections, where users type their password at Auth0. Through a social or enterprise connection, such as `google-oauth2`, `prompt=login` can go straight through on the user's Google session, and Auth0 still stamps `auth_time` as now. So with any other connection, use `never`, unless each one is set to make the user sign in again, as [Picking a Freshness](#picking-a-freshness) says.

### Keycloak

In the realm, create an OpenID Connect client with **Client authentication** on and the **Standard flow**, and add the callback URL to its **Valid redirect URIs**:

```php
'keycloak' => [
    'driver' => 'oidc',
    'name' => 'Keycloak',
    'issuer' => 'https://keycloak.example.com/realms/acme',
    'client_id' => env('KEYCLOAK_CLIENT_ID'),
    'client_secret' => env('KEYCLOAK_CLIENT_SECRET'),
],
```

The issuer is the realm's URL, `{host}/realms/{realm}`. While developing, Keycloak can run in Docker on `http://localhost:8080`, since Keyring accepts plain HTTP for `localhost`. The subject is the Keycloak user's ID.

Keyring's own integration suite signs in at a real Keycloak. The default `reauthenticate` works there in full: `auth_time` through the `claims` parameter, `prompt=login`, and the `iss` parameter on the callback (RFC 9207), which Keyring requires. That's with users signing in with Keycloak's own credentials. A realm that brokers another identity provider can send users there and back on its session, and still set `auth_time` to now. For such a realm, use `never`, unless every brokered provider makes the user sign in again, as [Picking a Freshness](#picking-a-freshness) says.

### Amazon Cognito

In the user pool, add a domain, then an app client with a client secret, the authorization code grant, the `openid`, `email`, and `profile` scopes, and the callback URL as an allowed callback URL. Cognito accepts `http://localhost` callback URLs for testing:

```php
'cognito' => [
    'driver' => 'oidc',
    'name' => 'Acme',
    'issuer' => 'https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_AbCdEf123',
    'client_id' => env('COGNITO_CLIENT_ID'),
    'client_secret' => env('COGNITO_CLIENT_SECRET'),
    'freshness' => 'never',
],
```

The issuer is `https://cognito-idp.{region}.amazonaws.com/{userPoolId}`, not the pool's domain. Its discovery document is served there, and names the endpoints on the domain, where users sign in. The subject is the user's `sub`, a UUID.

Cognito's ID tokens carry `auth_time`, but whether a confirm can make the user sign in again depends on the pool's branding. Managed login takes `prompt=login` and `max_age`. The classic hosted UI ignores both, so a confirm there lets a user with a Cognito session straight through, and Keyring refuses it with `StaleAuthentication`. So:

- With **managed login**, and users who sign in with the pool's own credentials, remove `'freshness' => 'never'` to get the default `reauthenticate`.
- With the **classic hosted UI**, keep `never`.
- With a federated identity provider in the pool, such as Google or a SAML provider, keep `never` too, unless each one makes the user sign in again. Cognito may send the user there and back on its session and still stamp a new `auth_time`. See [Picking a Freshness](#picking-a-freshness).

### Salesforce

Create a connected app, or an external client app, with OAuth turned on, the callback URL, and the `openid`, `email`, and `profile` scopes. Turn on **Require Proof Key for Code Exchange (PKCE)**, since Keyring always sends one:

```php
'salesforce' => [
    'driver' => 'oidc',
    'name' => 'Salesforce',
    'issuer' => 'https://login.salesforce.com',
    'client_id' => env('SALESFORCE_CLIENT_ID'),
    'client_secret' => env('SALESFORCE_CLIENT_SECRET'),
    'freshness' => 'never',
],
```

For a sandbox, the issuer is `https://test.salesforce.com`. To sign in at your org's My Domain, use that, such as `https://acme.my.salesforce.com`. The issuer in the ID token has to be the one configured, so check which one your org's tokens carry when users sign in through My Domain.

The subject is the user's identity URL, such as `https://login.salesforce.com/id/00D5e000000abcdEAA/0055e000001AbCdAAK`, which names their org and user. Salesforce documents `prompt=login`, but its discovery doesn't list `auth_time`, so the freshness is `never`.

> [!WARNING]
> Salesforce's ID tokens once reported `email_verified` as `true` for every user (known issue W-4338099, marked fixed in Winter '18). Whether an address counts as verified also depends on how the user was set up. Keyring never matches on the address, but if your own code [signs people up](sso.md#signing-up-with-a-provider) with it, check `email_verified` against Salesforce's userinfo endpoint first.

## OAuth 2.0 Providers

A provider without OpenID Connect has no ID token, so a driver reads who signed in from the provider's API with the access token, as Keyring's GitHub driver does. `OAuth2Provider` handles the state, PKCE, the code exchange, and client authentication. The driver supplies the endpoints and scopes, and turns the tokens into an `Identity`. Its [`freshness`](sso.md#freshness) is `never` unless the config says otherwise, since plain OAuth 2.0 can't ask for a new sign in or say when there was one.

Each driver below keeps the account's permanent ID as the subject, never a username or an address, and sets `emailVerified` only when the provider's API says the address is verified.

### Registering a Driver

Put the class in your app, such as `app/Sso/DiscordProvider.php`, and register it in your `KeyringServiceProvider`'s `boot()` method:

```php
use App\Sso\DiscordProvider;
use Keyring\Facades\Keyring;

Keyring::sso()->extend('discord', fn (array $config, string $name) => new DiscordProvider($name, $config));
```

Then use it as the `driver` in `sso.providers`:

```php
'discord' => [
    'driver' => 'discord',
    'client_id' => env('DISCORD_CLIENT_ID'),
    'client_secret' => env('DISCORD_CLIENT_SECRET'),
],
```

The `name`, `scopes`, `parameters`, `freshness`, and `token_endpoint_auth_method` options work with an OAuth 2.0 driver, as do `client_id` and `client_secret`. `issuer`, `tenant`, and `private_endpoints` belong to the OpenID Connect and Microsoft drivers, and an OAuth 2.0 driver ignores them. The issuer is a constant of the driver. Never change it once users have linked accounts, since a link is the pair of the issuer and the subject.

### Discord

In the Discord developer portal, open the application, and add the callback URL as a redirect under **OAuth2**:

```php
namespace App\Sso;

use Keyring\Enums\SsoFailure;
use Keyring\Exceptions\SsoFailed;
use Keyring\Sso\AuthorizationRequest;
use Keyring\Sso\Identity;
use Keyring\Sso\Metadata;
use Keyring\Sso\Providers\OAuth2Provider;
use Throwable;

/**
 * Sign in with Discord. The subject is the account's ID, a snowflake that
 * never changes: a username can be changed, and taken by someone else.
 */
class DiscordProvider extends OAuth2Provider
{
    public const string ISSUER = 'https://discord.com';

    protected function defaultLabel(): string
    {
        return 'Discord';
    }

    protected function authorizationEndpoint(): string
    {
        return 'https://discord.com/oauth2/authorize';
    }

    protected function tokenEndpoint(): string
    {
        return 'https://discord.com/api/oauth2/token';
    }

    protected function defaultScopes(): array
    {
        return ['identify', 'email'];
    }

    protected function identityFrom(AuthorizationRequest $request, array $tokens, array $query): Identity
    {
        try {
            $user = Metadata::http()->withToken($tokens['access_token'])
                ->get('https://discord.com/api/v10/users/@me')
                ->throw()
                ->json();
        } catch (Throwable) {
            throw SsoFailed::because(SsoFailure::Unavailable, "[{$this->name}]'s user API could not be read.");
        }

        if (! is_array($user) || ! is_string($user['id'] ?? null) || ! ctype_digit($user['id'])) {
            throw SsoFailed::because(SsoFailure::Unavailable, "[{$this->name}]'s user API named no account.");
        }

        // Only with the "email" scope: the address, which may be null, and
        // "verified", whether Discord has verified it.
        $email = is_string($user['email'] ?? null) ? $user['email'] : null;

        return new Identity(
            request: $request,
            provider: $this->name,
            issuer: self::ISSUER,
            subject: $user['id'],
            email: $email,
            emailVerified: $email !== null && ($user['verified'] ?? null) === true,
            name: match (true) {
                is_string($user['global_name'] ?? null) => $user['global_name'],
                is_string($user['username'] ?? null) => $user['username'],
                default => null,
            },
            claims: $user,
        );
    }
}
```

Discord's [user object](https://docs.discord.com/developers/resources/user) has the `email` and `verified` fields only with the `email` scope. Its token endpoint takes the secret in a header or the form, and an S256 PKCE verifier.

### Bitbucket

In the Bitbucket workspace's settings, add an OAuth consumer under **OAuth consumers**, with the callback URL and the **Account: Email** and **Account: Read** permissions:

```php
namespace App\Sso;

use Keyring\Enums\SsoFailure;
use Keyring\Exceptions\SsoFailed;
use Keyring\Sso\AuthorizationRequest;
use Keyring\Sso\Identity;
use Keyring\Sso\Metadata;
use Keyring\Sso\Providers\OAuth2Provider;
use Throwable;

/**
 * Sign in with Bitbucket Cloud. The subject is the account's UUID, which
 * never changes: a nickname can. The address is the primary one, and only
 * verified when Bitbucket says it's confirmed, which takes the consumer's
 * "email" permission. Without it, there's no address. Only the first page
 * of /user/emails is read, ten addresses: an account whose primary
 * address isn't among them signs in with none.
 */
class BitbucketProvider extends OAuth2Provider
{
    public const string ISSUER = 'https://bitbucket.org';

    public const string API = 'https://api.bitbucket.org/2.0';

    protected function defaultLabel(): string
    {
        return 'Bitbucket';
    }

    protected function authorizationEndpoint(): string
    {
        return 'https://bitbucket.org/site/oauth2/authorize';
    }

    protected function tokenEndpoint(): string
    {
        return 'https://bitbucket.org/site/oauth2/access_token';
    }

    protected function defaultScopes(): array
    {
        return ['account', 'email'];
    }

    protected function identityFrom(AuthorizationRequest $request, array $tokens, array $query): Identity
    {
        $user = $this->api($tokens['access_token'], '/user');

        if (! is_string($user['uuid'] ?? null) || $user['uuid'] === '') {
            throw SsoFailed::because(SsoFailure::Unavailable, "[{$this->name}]'s user API named no account.");
        }

        $email = null;
        $verified = false;

        foreach ($this->api($tokens['access_token'], '/user/emails', optional: true)['values'] ?? [] as $address) {
            if (is_array($address) && ($address['is_primary'] ?? null) === true && is_string($address['email'] ?? null)) {
                $email = $address['email'];
                $verified = ($address['is_confirmed'] ?? null) === true;
            }
        }

        return new Identity(
            request: $request,
            provider: $this->name,
            issuer: self::ISSUER,
            subject: $user['uuid'],
            email: $email,
            emailVerified: $verified,
            name: is_string($user['display_name'] ?? null) ? $user['display_name'] : null,
            claims: $user,
        );
    }

    /**
     * What the API answers at $path. Bitbucket answers a 403 for a
     * permission the consumer doesn't have, which is no answer at all for
     * an $optional one.
     *
     * @return array<array-key, mixed>
     *
     * @throws SsoFailed
     */
    protected function api(string $token, string $path, bool $optional = false): array
    {
        try {
            $response = Metadata::http()->withToken($token)->get(self::API.$path);
        } catch (Throwable) {
            throw SsoFailed::because(SsoFailure::Unavailable, "[{$this->name}]'s API could not be read at [{$path}].");
        }

        if ($optional && $response->forbidden()) {
            return [];
        }

        $body = $response->successful() ? $response->json() : null;

        if (! is_array($body)) {
            throw SsoFailed::because(SsoFailure::Unavailable, "[{$this->name}]'s API could not be read at [{$path}].");
        }

        return $body;
    }
}
```

`GET /2.0/user` needs the `account` permission and gives the account's `uuid`, such as `{d301aafa-d676-4ee0-88be-962be7417567}`. `GET /2.0/user/emails` needs `email`, and lists the addresses. The driver reads only the first page of ten, so an account whose primary address isn't among them signs in with none. A consumer's permissions may be fewer than the `scope` Keyring asks for.

Check these against Bitbucket's current docs:

- Keyring sends a PKCE challenge, a `scope`, and a `redirect_uri` with every request. Bitbucket's OAuth guide documents none of them. It's expected to ignore the PKCE parameters, so try a sign in before you ship.
- The `is_primary` and `is_confirmed` fields aren't in Bitbucket's current API reference, though the API has long answered with them.

### Facebook

In the Meta developer dashboard, create an app with **Facebook Login**, and add the callback URL to its **Valid OAuth Redirect URIs**. While the app is in development mode, Facebook accepts `localhost` redirects without them being listed:

```php
namespace App\Sso;

use Keyring\Enums\SsoFailure;
use Keyring\Exceptions\SsoFailed;
use Keyring\Sso\AuthorizationRequest;
use Keyring\Sso\Identity;
use Keyring\Sso\Metadata;
use Keyring\Sso\Providers\OAuth2Provider;
use Throwable;

/**
 * Sign in with Facebook. The subject is the app-scoped user ID, which never
 * changes for this app, but is a different one in another app. Facebook
 * doesn't say whether the address is verified, so it never is.
 */
class FacebookProvider extends OAuth2Provider
{
    public const string ISSUER = 'https://www.facebook.com';

    public const string GRAPH = 'https://graph.facebook.com/v27.0';

    protected function defaultLabel(): string
    {
        return 'Facebook';
    }

    protected function authorizationEndpoint(): string
    {
        return 'https://www.facebook.com/v27.0/dialog/oauth';
    }

    protected function tokenEndpoint(): string
    {
        return self::GRAPH.'/oauth/access_token';
    }

    protected function defaultScopes(): array
    {
        return ['public_profile', 'email'];
    }

    /**
     * Facebook takes the app secret as a parameter, not in a header.
     */
    protected function authMethod(): string
    {
        return 'client_secret_post';
    }

    protected function identityFrom(AuthorizationRequest $request, array $tokens, array $query): Identity
    {
        try {
            $user = Metadata::http()->withToken($tokens['access_token'])
                ->get(self::GRAPH.'/me', ['fields' => 'id,name,email'])
                ->throw()
                ->json();
        } catch (Throwable) {
            throw SsoFailed::because(SsoFailure::Unavailable, "[{$this->name}]'s Graph API could not be read.");
        }

        if (! is_array($user) || ! is_string($user['id'] ?? null) || ! ctype_digit($user['id'])) {
            throw SsoFailed::because(SsoFailure::Unavailable, "[{$this->name}]'s Graph API named no account.");
        }

        return new Identity(
            request: $request,
            provider: $this->name,
            issuer: self::ISSUER,
            subject: $user['id'],
            // Only with the "email" permission, and only when the account
            // has an address Facebook considers valid.
            email: is_string($user['email'] ?? null) ? $user['email'] : null,
            emailVerified: false,
            name: is_string($user['name'] ?? null) ? $user['name'] : null,
            claims: $user,
        );
    }
}
```

The [user](https://developers.facebook.com/docs/graph-api/reference/user/) `id` is unique to the app, so a user gets a new ID in another Facebook app, and links Facebook again. Facebook has no field that says the address is verified, so `emailVerified` is always `false`. An app that [signs people up](sso.md#signing-up-with-a-provider) with Facebook has to verify the address itself.

Check these against Facebook's current docs:

- Facebook's [manual login flow](https://developers.facebook.com/docs/facebook-login/guides/advanced/manual-flow) documents the code exchange as a `GET` with the secret in the query string. `OAuth2Provider` sends a `POST` form, which the Graph API takes for this endpoint, but try it.
- The manual flow doesn't document PKCE, so Facebook is expected to ignore the challenge.
- An app with **Require App Secret** turned on needs an `appsecret_proof` on every Graph API call. Add it to the `/me` request's query, as `hash_hmac('sha256', $tokens['access_token'], $this->config['client_secret'])`.
- Graph API versions expire after about two years, so move `v27.0` on when Meta asks.

### LinkedIn

LinkedIn speaks OpenID Connect, but several projects, including Keycloak, report that its ID tokens leave out the `nonce` the request sent, which the `oidc` driver requires. So this driver reads who signed in from LinkedIn's userinfo endpoint with the access token, as LinkedIn's [Sign In with LinkedIn](https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/sign-in-with-linkedin-v2) docs describe. In the LinkedIn developer portal, add that product to your app, and add the callback URL under **Auth**:

```php
namespace App\Sso;

use Keyring\Enums\SsoFailure;
use Keyring\Exceptions\SsoFailed;
use Keyring\Sso\AuthorizationRequest;
use Keyring\Sso\Identity;
use Keyring\Sso\Metadata;
use Keyring\Sso\Providers\OAuth2Provider;
use Throwable;

/**
 * Sign in with LinkedIn, reading who signed in from its userinfo endpoint
 * rather than its ID token, which leaves out the nonce Keyring's OpenID
 * Connect driver requires. The subject is LinkedIn's "sub", which is only
 * the same for this app.
 */
class LinkedInProvider extends OAuth2Provider
{
    public const string ISSUER = 'https://www.linkedin.com/oauth';

    protected function defaultLabel(): string
    {
        return 'LinkedIn';
    }

    protected function authorizationEndpoint(): string
    {
        return 'https://www.linkedin.com/oauth/v2/authorization';
    }

    protected function tokenEndpoint(): string
    {
        return 'https://www.linkedin.com/oauth/v2/accessToken';
    }

    protected function defaultScopes(): array
    {
        return ['openid', 'profile', 'email'];
    }

    /**
     * LinkedIn takes the client secret in the form.
     */
    protected function authMethod(): string
    {
        return 'client_secret_post';
    }

    protected function identityFrom(AuthorizationRequest $request, array $tokens, array $query): Identity
    {
        try {
            $user = Metadata::http()->withToken($tokens['access_token'])
                ->get('https://api.linkedin.com/v2/userinfo')
                ->throw()
                ->json();
        } catch (Throwable) {
            throw SsoFailed::because(SsoFailure::Unavailable, "[{$this->name}]'s userinfo endpoint could not be read.");
        }

        if (! is_array($user) || ! is_string($user['sub'] ?? null) || $user['sub'] === '') {
            throw SsoFailed::because(SsoFailure::Unavailable, "[{$this->name}]'s userinfo endpoint named no account.");
        }

        $email = is_string($user['email'] ?? null) ? $user['email'] : null;

        return new Identity(
            request: $request,
            provider: $this->name,
            issuer: self::ISSUER,
            subject: $user['sub'],
            email: $email,
            emailVerified: $email !== null && ($user['email_verified'] ?? null) === true,
            name: is_string($user['name'] ?? null) ? $user['name'] : null,
            claims: $user,
        );
    }
}
```

LinkedIn's `sub` is pairwise, so it differs for each app, and moving to another LinkedIn app means linking again. `email` and `email_verified` are optional, and a missing `email_verified` counts as unverified. LinkedIn's docs say Sign In with LinkedIn "does not verify user identities", so treat a sign in as proof of a LinkedIn account and nothing more.

Check these against LinkedIn's current docs:

- The issuer is the one in LinkedIn's live discovery document, `https://www.linkedin.com/oauth`. Its docs still show `https://www.linkedin.com`. This driver reads no ID token, so the issuer is only the name its links are kept under. Pick it once and leave it.
- LinkedIn documents PKCE only for native apps. Keyring always sends a challenge, and the token endpoint mentions the code verifier in its errors, so it's expected to check it. Try a sign in.
- LinkedIn's guide says to register HTTPS redirect URLs, so you may need a tunnel while developing.

### Writing Your Own

Any other OAuth 2.0 provider follows the same shape. Extend `Keyring\Sso\Providers\OAuth2Provider`, and:

1. Return the provider's endpoints from `authorizationEndpoint()` and `tokenEndpoint()`, and its scopes from `defaultScopes()`. Override `defaultLabel()` for the button's text.
2. Override `authMethod()` to return `client_secret_post` when the provider only takes the secret in the form. The default is a `Basic` header, or the config's `token_endpoint_auth_method`. To accept another method, such as `private_key_jwt`, add it to `allowedAuthMethods()` and send it in your own `exchange()`.
3. In `identityFrom()`, read the user with `Metadata::http()->withToken($tokens['access_token'])`. It has short timeouts and follows no redirects. Turn any failure into `SsoFailed::because(SsoFailure::Unavailable, ...)`, without the token in the message.
4. Use the account's permanent ID as the `subject`: one that never changes and is never reused. Never a username, a handle, or an address. Check the provider's docs for the field. Spotify's, for example, says to link on `account_id`, not `id`.
5. Pick one `ISSUER` for the provider, such as its website, and never change it.
6. Set `emailVerified` to `true` only when the provider's API says the address is verified. Treat anything else, such as a missing field or the string `"true"`, as `false`. Facebook and Spotify never say, so for them it's always `false`.
7. Leave `freshness()` alone. `never` is right for a provider that can't be asked for a new sign in, and `supportsReauthentication()` stays `false`.
8. A refused code answered with a `200` and an `error` in the body, as GitHub and Slack do, is already read as a failed exchange by `OAuth2Provider`.
9. Test it the way Keyring's tests for these examples do (`tests/Feature/Sso/DocsExamplesTest.php`): `Http::fake()` the token endpoint and the API with the bodies from the provider's docs, and check the subject, a verified, an unverified, and a missing address, and a missing scope.

`OAuth2Provider` reads the callback from the query string. For a provider that posts it back (`response_mode=form_post`), override `postsBack()` to return `true`, as the Apple driver does, and Keyring [holds the `POST`](#how-the-callback-comes-back) for the browser that started the sign-in.

## Sign in with Apple

Keyring's `apple` driver signs users in with their Apple Account. Apple speaks OpenID Connect, with a few differences that the driver handles:

- When you ask for the user's name or address, Apple sends them back with a `POST` from `appleid.apple.com`. The browser doesn't send the session cookie with that `POST`, so Keyring ties it to the browser with a cookie of its own. See [How the Callback Comes Back](#how-the-callback-comes-back).
- The client secret is a JWT signed with your Sign in with Apple key. Keyring signs a new one for each request, so there's no secret to renew.
- Apple sends the user's name once, on their first sign-in with your app, and never again.
- Apple asks apps to revoke a user's tokens when their account goes, and tells apps, server to server, when a user stops using Sign in with Apple with them. Keyring does both. See [When a User Leaves](#when-a-user-leaves).

The endpoints and claims here were checked against Apple's documentation and its discovery document on 5 December 2026. The driver runs in Keyring's test suite against a fake of Apple. Nobody has signed in at Apple with it for real yet, so try a sign-in before you rely on it.

### Setting Up at Apple

You need a paid Apple Developer Program membership. In the developer portal, under **Certificates, Identifiers & Profiles**:

1. Under **Identifiers**, open your app's App ID, or register one, and turn on **Sign in with Apple**. A website needs an App ID too: it's what groups your Services IDs together.
2. Under **Identifiers**, register a **Services ID**, such as `com.example.web`. This is your `client_id`. Turn on **Sign in with Apple** for it, and click **Configure**.
3. In that dialog, pick the App ID from step 1 as the primary App ID. Under **Domains and Subdomains**, add your domain without a scheme, such as `example.com`. Under **Return URLs**, add the [callback URL](sso.md#the-callback-url), `https://example.com/auth/apple/callback`. Apple takes only HTTPS URLs, and no `localhost` or IP address, so you need a tunnel with a real hostname while developing.
4. Under **Keys**, register a key with **Sign in with Apple** turned on, and configure it with the same primary App ID. Download the `.p8` file. Apple lets you download it only once. The key's ID is on its page.
5. Your **Team ID** is under **Membership details** on your account page, and at the top right of the portal.
6. In the App ID's **Sign in with Apple** settings, set the **Server-to-Server Notification Endpoint** to `https://example.com/auth/apple/notifications`. Apple sends the notifications for that primary App ID, so add its bundle ID, such as `com.example.app`, to `notification_audiences` in [the config](#the-config). See [When a User Leaves](#when-a-user-leaves).

Apple used to ask you to host a domain verification file at `/.well-known/apple-developer-domain-association.txt`. Its current instructions don't, and the domain in step 3 is enough. If the portal asks for the file, follow its steps.

### The Config

Add the provider under `sso.providers`:

```php
'apple' => [
    'driver' => 'apple',
    'client_id' => env('APPLE_CLIENT_ID'),
    'team_id' => env('APPLE_TEAM_ID'),
    'key_id' => env('APPLE_KEY_ID'),
    'private_key' => env('APPLE_PRIVATE_KEY'),
    'notification_audiences' => [env('APPLE_APP_ID')],
],
```

- `client_id` is the Services ID, such as `com.example.web`.
- `team_id` is your 10-character Team ID.
- `key_id` is the 10-character ID of the key.
- `private_key` is the path to the `.p8` file, such as `storage_path('apple/AuthKey_ABC123DEFG.p8')`, or its contents. Contents in an environment variable may have their line breaks written as `\n`. Keep the file out of version control.

`notification_audiences` lists the App IDs a [server-to-server notification](#when-a-user-leaves) may be for besides the Services ID: Apple's documentation shows a bundle ID as their `aud`, and you register the endpoint on the primary App ID, so put its bundle ID there. Without it, only notifications for the Services ID are taken.

Leave out `issuer`: it's Apple's, `https://appleid.apple.com`. It's only there to point the driver at a stand-in for Apple in tests, as the contract suite does, since whoever answers at the issuer is trusted to say who signed in. Outside the `local` and `testing` environments, an `issuer` other than Apple's stops the provider being built.

There's no `client_secret`. Keyring signs one with the key for each request to Apple, as an ES256 JWT from your team (`iss`) for the Services ID (`sub`), for Apple (`aud`), valid for 5 minutes, and sends it in the form. The key is checked when the provider is built, so a provider with a missing or unreadable key is left off the login page and reported.

Keyring asks for the `name` and `email` scopes. With `'scopes' => ['email']`, Apple doesn't ask the user for their name. `openid` isn't added, since Apple sends an ID token anyway.

The subject is the user's ID for your team. It's the same across every Services ID and app your team has, and different at another team. If you transfer your app to another team, each user gets a new subject there, and Apple's transfer process says how to move your links over.

### How the Callback Comes Back

Apple sends the user back with a `POST` to the callback URL, from its own site. A browser leaves the `SameSite=Lax` session cookie off a cross-site `POST`, so Keyring can't find the sign-in in the session. Keyring handles it in steps:

1. When it sends the user to Apple, Keyring gives the browser a second cookie, `sso_binding_` and part of the sign-in's state's hash (`__Secure-` in front on HTTPS; `sso.cookie` renames it). It holds a random value and lasts as long as the sign-in, `request_for`. It's `HttpOnly`, `Secure` and `SameSite=None`, so the browser sends it with Apple's `POST`. Its path is the callback's, so no other page of your app gets it, and it's kept to the host that set it, even with `session.domain` set. Keyring keeps only its hash, beside the state. Each sign-in has its own, so a browser can have several going at once.
2. The `POST` callback runs without the session and without the CSRF check, under the `keyring-login-options` limiter. It takes the `POST` only with the cookie the state was started with, and each state's `POST` only once. It keeps what Apple posted in the cache for 60 seconds under a one-time key, and answers with a `303` to the callback URL with `?resume=` and that key.
3. The browser follows it with a `GET`, which brings the session cookie. The key is redeemed there once, within the 60 seconds, and only with the same cookie, which is then taken back. What it held moves into the browser's session, encrypted. The callback then finishes as it does for any other provider: the state has to be in the session, and the ID token has to carry the sign-in's nonce.
4. If the callback sends the user somewhere first, such as to confirm it's them before a link, or with a `429`, the same URL finishes it when they come back, from the session, until the sign-in is used or `request_for` runs out. No other browser can use the key. A sign-in in between forgets it, as a sign-in forgets every link or confirm in progress.

So someone who posts their own Apple code to your callback, from their own sign-in, can't sign a victim's browser in as them. Their state isn't in the victim's session, even if they managed to plant their cookie. Your session cookie stays `SameSite=Lax`. Keep `SESSION_SAME_SITE` at `lax`, as for every provider.

> [!WARNING]
> The state's binding and the one-time key are kept in the cache store `cache.limiter` names, whatever your session driver. With more than one server, that store has to be shared, such as Redis or the database, or Apple's `POST` and the `GET` after it may land on servers that don't see each other's.

| Method | URI | Name | Does |
|---|---|---|---|
| `POST` | `/auth/{provider}/callback` | `keyring.sso.hold` | Takes a callback that a provider like Apple posts back, and sends the browser on to `keyring.sso.callback`. Uses the `keyring-login-options` rate limiter. |
| `POST` | `/auth/{provider}/notifications` | `keyring.sso.notifications` | Takes the provider's [server-to-server notifications](#when-a-user-leaves). Uses the `keyring-provider-notifications` rate limiter, 600 a minute per IP address. |

Both routes only match the providers in `sso.providers`, by name, so a `POST` route of your own under `/auth/{name}/`, for a name Keyring doesn't configure, keeps working. Register your own routes for a configured provider's name elsewhere. A `POST` without the right cookie is sent on to the callback with nothing, and fails there as an unknown state would. A `GET` to the callback with a `code` and `state`, which Apple never sends, fails too.

Keyring doesn't send Apple a PKCE challenge, since Apple doesn't document one. The nonce in the ID token is what ties the code to the sign-in, as OpenID Connect provides, and the `POST` never puts the code in a URL.

> [!NOTE]
> The binding cookie is kept to the host whose response set it, and to the callback's path. With a [frontend Laravel doesn't serve](sso.md#frontends-laravel-doesnt-serve) on a host of its own, Laravel's response sets it for Laravel's host, but Apple posts to the frontend's callback URL, so it never comes back. Use Apple only where the callback URL is on the host that answers the redirect route, such as [one origin](headless.md#one-origin) with the proxy passing both the callback's `POST` and its `GET` to Laravel, with their cookies. This hasn't been tried with Keyring.

### What Apple Sends

| `Identity` | From Apple |
|---|---|
| `issuer` | `https://appleid.apple.com` |
| `subject` | The `sub` claim, such as `001234.8f2b1c9e0d7a4b6c...0921`. |
| `email` | The `email` claim, which may be a [private relay address](#private-relay-addresses). |
| `emailVerified` | `email_verified`, which Apple sends as `true` or as the string `"true"`. Keyring takes both. |
| `name` | The user's first and last name, on their first sign-in with your app only. `null` on every sign-in after. |
| `authTime` | The `auth_time` claim, when the user last signed in to their Apple Account. Apple's ID tokens carry it, though its documentation and discovery document don't list it, so it's `null` if a token leaves it out. |
| `claims` | The ID token's claims, with `email_verified` and `is_private_email` as booleans, and on the first sign-in, `user`, the JSON Apple posted: `['name' => ['firstName' => ..., 'lastName' => ...], 'email' => ...]`. |
| `refreshToken` | Apple's refresh token, which Keyring keeps on the link to [revoke](#when-a-user-leaves). Never in an event that's queued. |

> [!WARNING]
> Apple posts `user` beside the code, not in the ID token, so nothing signs it, and whoever's browser posts it could have changed it. Treat its name like one the user typed, and never take the address in it: use `email` and `emailVerified`, from the ID token.

The name comes with the first sign-in only, even if that sign-in fails at your app, such as for an account nobody linked. If you [sign people up](sso.md#signing-up-with-a-provider) with Apple, take the name from that first callback, or ask for it. Apple's own advice is to keep it as soon as it arrives. A user can make Apple ask again by removing your app under **Sign in with Apple** in their Apple Account settings. That sends your app a [`consent-revoked` notification](#when-a-user-leaves), which signs them out but keeps their link, so their next sign-in with Apple finds their account again and brings the name with it.

### Private Relay Addresses

A user can choose **Hide My Email**. Apple then gives your app an address like `x7kq2m9p4d@privaterelay.appleid.com`, unique to your team, which forwards to their real one. Keyring marks it verified, since Apple vouches for it, and sets `claims['is_private_email']` to `true`. Keyring also sets it for any address at `privaterelay.appleid.com` when Apple leaves the claim out.

Apple only forwards mail to a relay address from the domains and addresses you register. In the developer portal, under **Services**, **Sign in with Apple for Email Communication**, add the domains or addresses your app sends mail from. Each domain needs an SPF record that passes, and Apple recommends DKIM too. Otherwise Keyring's emails, such as [new sign-in alerts](security-log-and-emails.md), never reach the user.

The relay address is a real address, but nobody else can have it, and the user can turn forwarding off at any time. Don't treat it as their usual address, and don't match accounts on it. Keyring matches on the issuer and subject anyway.

### Freshness

Apple's `freshness` is `never` by default. Apple's ID tokens carry `auth_time`, but Apple doesn't document `prompt=login` or `max_age`, so it can't be asked for a new sign-in, and `reauthenticate` is refused. A user still signed in to their Apple Account goes straight through, so a sign-in with Apple is never fresh, and the confirm page only offers it toward a level. A user whose only way in is Apple has to [set a password or add a passkey](sso.md#users-whose-only-way-in-is-never-fresh) before changing how they sign in. `'freshness' => 'round_trip'` is taken too, after reading [what that gives away](sso.md#freshness).

### When a User Leaves

Apple asks apps to revoke a user's tokens when the user's account goes, and an app on the App Store has to. Keyring keeps the refresh token Apple gives at each sign-in on the link, as its `secret`, encrypted with your app's key, never shown, logged or put in an event that's queued. Whenever the link goes, Keyring revokes the token at Apple's `/auth/revoke`:

- the user unlinks Apple from their settings,
- the account is deleted for good (a soft delete keeps the link, since the account may come back),
- or your app deletes the link, such as from an admin page. Deleting it through Eloquent is enough. A query that deletes links in bulk skips their events, so fetch those links first, and once the query has deleted them, revoke each with `app(TokenRevocations::class)->revoke($link)`. A revocation that runs while the link is still there is skipped, as for an account linked again.

The revocation is queued (`Keyring\Sso\RevokeProviderToken`) once the transaction the link was deleted in commits, with the token encrypted in the queue, so removing the link never waits on Apple or fails with it, and a link whose delete rolls back keeps working. It's tried 5 times, 1 minute, 5 minutes, 30 minutes and 2 hours apart, then reported to your exception handler. On the `sync` queue it's tried once, and a failure is reported. Revoking a token ends everything the user authorized your app to have at Apple, so a try that runs after the user has linked the same Apple Account again is skipped: it would end the new link's sign-in too. A driver of your own can revoke too, by implementing `Keyring\Contracts\RevokesTokens`.

Apple also tells your app, server to server, when a user stops using Sign in with Apple with it, deletes their Apple Account, or turns relay forwarding off or on. Keyring takes these at `POST /auth/apple/notifications`, which you register in [step 6](#setting-up-at-apple). Each is a JWT Apple signed with one of its keys, checked for Apple's issuer, your client ID or one of your `notification_audiences`, and a time of issue in the last day, and acted on once however often Apple sends it. A copy that comes while the first is still being acted on is answered `503`, so if the first fails, Apple's next try still acts on it. If acting on one fails, such as a listener of yours throwing, nothing it changed in the database is kept, and it's acted on when Apple sends it again.

| Answer | When |
|---|---|
| `200`, with `{}` | Keyring acted on it, already had, or it's for an account nobody linked. |
| `400` | It failed a check: it isn't Apple's, for your app, or recent. |
| `503` | Apple's keys couldn't be read to check it, or it names a key Keyring already looked for in the last minute, or a copy of it is still being acted on, so Apple sends it again later. |

| Apple's Event | What Keyring Does |
|---|---|
| `consent-revoked` | The user stopped using Sign in with Apple with your app, which Apple treats as signing out. Keyring [signs them out everywhere](devices-and-sessions.md#for-administrators), with `provider_signed_out`, and forgets the link's refresh token without revoking it, since Apple has already let go. The link stays, so they can sign in with Apple again, which asks them to share their name and address again. |
| `account-delete` | The user deleted their Apple Account. Keyring signs them out everywhere and deletes the link, without revoking anything, even if it was their only way in, and logs `provider_unlinked`. Apple sends it as `account-delete` and documents it as `account-deleted`, and Keyring takes both. |
| `email-disabled`, `email-enabled` | Sets the link's `meta('email_forwarding')` to `false` or `true`. |

Signing out everywhere ends every session of the user's, whatever they signed in with, since Keyring doesn't note which sign-in method started a session. It also does what [`Sessions::signOutEverywhere()`](devices-and-sessions.md#for-administrators) always does: their "remember me" cookies stop working, no device stays trusted, and an email change waiting for confirmation is cancelled.

A user whose only way in was Apple has no way to sign in once their Apple Account is deleted. They come back through a [password reset](protected-changes.md#resetting-the-password) to their address. Apple stops forwarding mail to a relay address when the account is deleted, so a user who hid their address can only come back through you: give support a way to change their address first.

A `consent-revoked` or `account-delete` that happened more than a minute before the link was made or last signed in with, by its `event_time`, or when that's missing, when Apple issued it, is about an earlier grant. It leaves the link and its refresh token alone, and ends only the sessions that started more than a minute before it happened, so a user who stopped using Apple and then signed in with it again isn't signed out of the new sign-in by a late copy of the first. The minute allows for Apple's clock and your server's disagreeing: an event made just after a sign-in is never dropped, though one made just before it still signs the user out.

Each dispatches `Keyring\Events\ProviderNotified`, with the user, the link and the `ProviderNotification`, whose `signsOut()` is true for the first two and `unlinks()` for `account-delete` alone. A notification for an account nobody linked, or of a type Keyring doesn't know, does nothing. Keyring keeps sending its own emails to the account's address while forwarding is off, and Apple drops them, so listen for `email-disabled` and ask the user for an address that reaches them:

```php
use Illuminate\Support\Facades\Event;
use Keyring\Events\ProviderNotified;
use Keyring\Sso\ProviderNotification;

Event::listen(function (ProviderNotified $event) {
    if ($event->notification->type === ProviderNotification::EMAIL_DISABLED) {
        $event->user->notify(new AskForAnotherAddress);
    }
});
```

`AskForAnotherAddress` is yours, sent some way other than the relay address, such as on their next visit. A driver of your own can take notifications by implementing `Keyring\Contracts\ReceivesNotifications`.
