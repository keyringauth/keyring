<?php

declare(strict_types=1);

namespace Keyring\Sso\Providers;

use InvalidArgumentException;
use Keyring\Contracts\ReceivesNotifications;
use Keyring\Contracts\RevokesTokens;
use Keyring\Enums\SsoFailure;
use Keyring\Enums\SsoFreshness;
use Keyring\Exceptions\SsoFailed;
use Keyring\Sso\AuthorizationRequest;
use Keyring\Sso\Identity;
use Keyring\Sso\Metadata;
use Keyring\Sso\ProviderNotification;
use Keyring\Sso\SignedToken;
use OpenSSLAsymmetricKey;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Throwable;

/**
 * Sign in with Apple: OpenID Connect at appleid.apple.com, with what Apple
 * does its own way.
 *
 * - Asked for the user's name or address, Apple only sends them back with
 *   a POST from its own site (response_mode=form_post), which Keyring takes
 *   through CallbackBindings.
 * - The client secret is a JWT the app signs with its Sign in with Apple
 *   key (ES256), which this signs afresh for each code it exchanges, so
 *   there's nothing to renew. The config gives the Services ID as the
 *   "client_id", the "team_id", the key's "key_id" and the "private_key":
 *   the .p8 file's contents or its path.
 * - The name only comes once, on the user's first sign in with the app, in
 *   the POST's "user" field and not the ID token. It's the identity's name
 *   then, and null on every sign in after. Apple doesn't sign it.
 * - email_verified and is_private_email are true or false, or "true" or
 *   "false": both are read, and kept in the claims as booleans. A private
 *   relay address (@privaterelay.appleid.com) is verified, and only
 *   forwards mail from the domains the app registered with Apple.
 * - Apple documents no PKCE, so none is sent, and the nonce is what ties
 *   the code to this sign in. Its ID tokens carry auth_time, though Apple
 *   doesn't document it, but it takes neither prompt=login nor max_age, so
 *   its freshness is never by default, and can't be reauthenticate.
 * - The subject is the user's ID for the app's team, the same for every
 *   Services ID and app the team has.
 * - Its server-to-server notifications are for the primary App ID the
 *   endpoint is registered on, so their "aud" may be its bundle ID rather
 *   than the Services ID: "notification_audiences" lists those taken
 *   besides the client ID.
 * - "issuer" is Apple's, and only set to point the driver at a stand-in
 *   for Apple, such as the contract suite's: another is refused outside
 *   the local and testing environments.
 */
class AppleProvider extends OidcProvider implements ReceivesNotifications, RevokesTokens
{
    public const string ISSUER = 'https://appleid.apple.com';

    /**
     * A private relay address's domain.
     */
    public const string RELAY_DOMAIN = 'privaterelay.appleid.com';

    /**
     * Seconds each client secret is valid for: long enough for the one
     * request it's made for. Apple takes up to six months.
     */
    public const int SECRET_FOR = 300;

    /**
     * Seconds a server-to-server notification is taken for after Apple
     * issued it, as it sends one again until it's answered.
     */
    public const int NOTIFICATION_FOR = 86400;

    /**
     * Apple's error for a user who cancelled.
     */
    protected const string CANCELLED = 'user_cancelled_authorize';

    /**
     * The App IDs a notification may be for besides the client ID.
     *
     * @var list<string>
     */
    protected array $notificationAudiences;

    /**
     * @param  array<string, mixed>  $config
     */
    public function __construct(string $name, array $config)
    {
        $issuer = $config['issuer'] ?? self::ISSUER;

        // A stand-in's issuer would trust whoever answers there to say who
        // signed in, so it's only for an app running locally or in tests.
        if ($issuer !== self::ISSUER && ! app()->environment(['local', 'testing'])) {
            throw new InvalidArgumentException("Identity provider [{$name}] names an issuer other than Apple's, which is only for a stand-in for Apple in the local or testing environment.");
        }

        parent::__construct($name, [...$config, 'issuer' => $issuer]);

        foreach (['team_id', 'key_id', 'private_key'] as $key) {
            if (! is_string($config[$key] ?? null) || $config[$key] === '') {
                throw new InvalidArgumentException("Identity provider [{$name}] needs a {$key}.");
            }
        }

        // An environment variable that isn't set is left out, as a scope is.
        $audiences = $config['notification_audiences'] ?? [];
        $audiences = is_array($audiences) && array_is_list($audiences) ? array_values(array_filter($audiences, fn (mixed $audience) => $audience !== null && $audience !== '')) : null;

        if ($audiences === null || ! array_all($audiences, fn (mixed $audience) => is_string($audience))) {
            throw new InvalidArgumentException("Identity provider [{$name}] has \"notification_audiences\" that aren't a list of App IDs.");
        }

        $this->notificationAudiences = $audiences;

        $this->privateKey();
    }

    protected function defaultLabel(): string
    {
        return 'Apple';
    }

    public function postsBack(): bool
    {
        return true;
    }

    /**
     * Apple takes the secret in the form alone, as its discovery says.
     */
    protected function authMethod(): string
    {
        return 'client_secret_post';
    }

    protected function usesPkce(): bool
    {
        return false;
    }

    /**
     * Apple's own scopes, with no openid: Apple sends an ID token anyway,
     * and documents only these two.
     */
    protected function defaultScopes(): array
    {
        return ['name', 'email'];
    }

    protected function scopes(): array
    {
        // A list of strings once the constructor has checked it.
        return $this->config['scopes'] ?? $this->defaultScopes();
    }

    public function supportsReauthentication(): bool
    {
        return false;
    }

    protected function defaultFreshness(): SsoFreshness
    {
        return SsoFreshness::Never;
    }

    /**
     * Only what Apple documents: no login_hint, which it doesn't take.
     */
    protected function authorizationParameters(AuthorizationRequest $request): array
    {
        $parameters = parent::authorizationParameters($request);
        unset($parameters['login_hint']);

        return $parameters;
    }

    protected function checkCallback(array $query): void
    {
        if (($query['error'] ?? null) === self::CANCELLED) {
            throw SsoFailed::because(SsoFailure::Denied, "The user declined to sign in with [{$this->name}].");
        }

        parent::checkCallback($query);
    }

    /**
     * A client secret for one request: a JWT from the team (iss) for the
     * Services ID (sub), for Apple (aud), signed with the key.
     */
    protected function clientSecret(): string
    {
        $now = now()->getTimestamp();

        $signed = $this->encode(['alg' => 'ES256', 'kid' => $this->config['key_id']])
            .'.'.$this->encode([
                'iss' => $this->config['team_id'],
                'iat' => $now,
                'exp' => $now + static::SECRET_FOR,
                'aud' => $this->issuer(),
                'sub' => $this->clientId(),
            ]);

        if (! openssl_sign($signed, $signature, $this->privateKey(), OPENSSL_ALGO_SHA256) || ! is_string($signature)) {
            throw SsoFailed::because(SsoFailure::ExchangeFailed, "[{$this->name}]'s client secret could not be signed."); // @codeCoverageIgnore
        }

        return $signed.'.'.Base64UrlSafe::encodeUnpadded($this->rawSignature($signature));
    }

    protected function identityFrom(AuthorizationRequest $request, array $tokens, array $query): Identity
    {
        $identity = parent::identityFrom($request, $tokens, $query);
        $user = $this->user($query);
        $email = $identity->email;

        return new Identity(
            request: $identity->request,
            provider: $identity->provider,
            issuer: $identity->issuer,
            subject: $identity->subject,
            email: $email,
            emailVerified: $identity->emailVerified,
            name: $this->fullName($user),
            authTime: $identity->authTime,
            amr: $identity->amr,
            acr: $identity->acr,
            refreshToken: $identity->refreshToken,
            claims: [
                ...$identity->claims,
                'email_verified' => $this->emailVerified($identity->claims),
                'is_private_email' => self::truthy($identity->claims['is_private_email'] ?? null)
                    || ($email !== null && str_ends_with(strtolower($email), '@'.self::RELAY_DOMAIN)),
                ...($user === null ? [] : ['user' => $user]),
            ],
        );
    }

    /**
     * Revoke a refresh token at Apple's revocation endpoint, with a client
     * secret signed for it, which ends what the user authorized: Apple asks
     * for this when a user deletes their account.
     */
    public function revoke(#[\SensitiveParameter] string $refreshToken): void
    {
        $endpoint = $this->endpoint('revocation_endpoint');

        try {
            $response = Metadata::http()->asForm()->post($endpoint, [
                'client_id' => $this->clientId(),
                'client_secret' => $this->clientSecret(),
                'token' => $refreshToken,
                'token_type_hint' => 'refresh_token',
            ]);
        } catch (Throwable) {
            throw SsoFailed::because(SsoFailure::Unavailable, "[{$this->name}]'s revocation endpoint could not be reached.");
        }

        if ($response->failed()) {
            throw SsoFailed::because(SsoFailure::ProviderError, "[{$this->name}] refused to revoke the token ({$response->status()}).");
        }
    }

    /**
     * A server-to-server notification: Apple posts {"payload": "<JWT>"},
     * signed with one of the keys it signs ID tokens with, from Apple, for
     * this app (the client ID, or one of "notification_audiences"), issued
     * within NOTIFICATION_FOR, with the event in its "events" claim, a JSON
     * string. Its "jti" is its ID, or failing one, the payload's hash. When
     * it happened is the event's "event_time", which Apple sends in
     * milliseconds or seconds, or failing that, when it was issued. Apple
     * documents account deletion as "account-deleted" and has sent
     * "account-delete": both are ACCOUNT_DELETED.
     *
     * @throws SsoFailed unavailable when Apple's keys can't be read, so Apple tries again, and an invalid token otherwise
     */
    public function notification(array $body): ProviderNotification
    {
        $payload = $body['payload'] ?? null;

        if (! is_string($payload)) {
            $this->refuse('The notification has no payload.');
        }

        try {
            $token = SignedToken::parse($payload);
        } catch (InvalidArgumentException $e) {
            $this->refuse('The notification is unreadable: '.$e->getMessage());
        }

        if (! in_array($token->algorithm(), SignedToken::ALGORITHMS, true) || ! $this->signedByProvider($token)) {
            $this->refuse('The notification is not signed by any of the provider\'s keys.');
        }

        $claims = $token->claims;
        $audience = is_string($claims['aud'] ?? null) ? [$claims['aud']] : ($claims['aud'] ?? null);
        $issued = static::time($claims['iat'] ?? null);
        $now = now()->getTimestamp();

        if (($claims['iss'] ?? null) !== $this->issuer()) {
            $this->refuse('The notification is from another issuer.');
        }

        if (! is_array($audience) || array_intersect($this->notificationAudiences(), $audience) === []) {
            $this->refuse('The notification is for another app.');
        }

        if ($issued === null || $issued - static::LEEWAY > $now || $issued < $now - static::NOTIFICATION_FOR) {
            $this->refuse('The notification is too old, or from the future.');
        }

        $event = is_string($claims['events'] ?? null) ? json_decode($claims['events'], true, 8) : ($claims['events'] ?? null);

        if (! is_array($event) || ! is_string($event['type'] ?? null) || ! is_string($event['sub'] ?? null) || $event['sub'] === '' || strlen($event['sub']) > 255) {
            $this->refuse('The notification names no event, or no user.');
        }

        return new ProviderNotification(
            provider: $this->name,
            issuer: $this->issuer(),
            subject: $event['sub'],
            type: $event['type'] === 'account-deleted' ? ProviderNotification::ACCOUNT_DELETED : $event['type'],
            id: is_string($claims['jti'] ?? null) && $claims['jti'] !== '' ? $claims['jti'] : hash('sha256', $payload),
            email: is_string($event['email'] ?? null) ? $event['email'] : null,
            event: $event,
            time: static::eventTime($event['event_time'] ?? null) ?? $issued,
        );
    }

    /**
     * Who a notification may be for: the client ID, and the App IDs in
     * "notification_audiences", such as the primary App ID's bundle ID.
     *
     * @return list<string>
     */
    protected function notificationAudiences(): array
    {
        return [$this->clientId(), ...$this->notificationAudiences];
    }

    /**
     * An event's time in seconds: Apple sends milliseconds, and its
     * documentation shows seconds. A number past the year 5000 in seconds
     * is taken as milliseconds.
     */
    protected static function eventTime(mixed $value): ?int
    {
        $time = static::time($value);

        return $time !== null && abs($time) >= 100_000_000_000 ? intdiv($time, 1000) : $time;
    }

    /**
     * Apple sends email_verified as a boolean or as a string of one.
     */
    protected function emailVerified(array $claims): bool
    {
        return self::truthy($claims['email_verified'] ?? null);
    }

    /**
     * The "user" Apple posts on the user's first sign in with the app: their
     * name, and the address they chose to share.
     *
     * @param  array<array-key, mixed>  $query
     * @return array<string, mixed>|null
     */
    protected function user(array $query): ?array
    {
        $user = is_string($query['user'] ?? null) ? json_decode($query['user'], true, 4) : null;

        return is_array($user) && ! array_is_list($user) ? $user : null;
    }

    /**
     * @param  array<string, mixed>|null  $user
     */
    protected function fullName(?array $user): ?string
    {
        $name = is_array($user['name'] ?? null) ? $user['name'] : [];

        $parts = array_map(fn (mixed $part) => is_string($part) ? trim($part) : '', [$name['firstName'] ?? null, $name['lastName'] ?? null]);
        $full = implode(' ', array_filter($parts, fn (string $part) => $part !== ''));

        return $full === '' ? null : mb_substr($full, 0, 255);
    }

    protected static function truthy(mixed $value): bool
    {
        return $value === true || $value === 'true';
    }

    /**
     * The key from the config: the .p8 file's contents, or its path. An
     * environment variable may hold the contents with its line breaks as
     * "\n".
     *
     * @throws InvalidArgumentException when it isn't a P-256 private key
     */
    protected function privateKey(): OpenSSLAsymmetricKey
    {
        $configured = $this->config['private_key'];
        $pem = str_contains($configured, '-----BEGIN') ? str_replace('\n', "\n", $configured) : (is_file($configured) && is_readable($configured) ? file_get_contents($configured) : false);
        $key = is_string($pem) ? openssl_pkey_get_private($pem) : false;
        $details = $key === false ? false : openssl_pkey_get_details($key);

        if ($key === false || ! is_array($details) || ($details['ec']['curve_name'] ?? null) !== 'prime256v1') {
            throw new InvalidArgumentException("Identity provider [{$this->name}] has a \"private_key\" that isn't a Sign in with Apple key (a .p8 file, or its contents).");
        }

        return $key;
    }

    /**
     * OpenSSL's DER signature as JWS wants it: r and s, 32 bytes each.
     */
    protected function rawSignature(string $der): string
    {
        $raw = '';
        $offset = 2;

        foreach ([0, 1] as $ignored) {
            $length = ord($der[$offset + 1]);
            $raw .= str_pad(ltrim(substr($der, $offset + 2, $length), "\0"), 32, "\0", STR_PAD_LEFT);
            $offset += 2 + $length;
        }

        return $raw;
    }

    /**
     * @param  array<string, mixed>  $value
     */
    protected function encode(array $value): string
    {
        return Base64UrlSafe::encodeUnpadded(json_encode($value, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
    }
}
