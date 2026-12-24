<?php

declare(strict_types=1);

namespace Keyring\Sso;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cookie;
use Keyring\Support\Cookies;
use Keyring\Support\Duration;
use Keyring\Support\EncryptedSession;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Symfony\Component\HttpFoundation\Cookie as SymfonyCookie;

/**
 * Ties a callback a provider posts back (response_mode=form_post, as Apple
 * sends it) to the browser that started the sign in, without the session.
 *
 * The POST comes from the provider's site, so the browser leaves the
 * SameSite=Lax session cookie off it, and the request the state names can't
 * be found. So starting such a sign in also gives the browser a cookie of
 * its own: a random value, SameSite=None so the POST brings it, HttpOnly,
 * Secure, and kept to the callback's path, so no other page of the app is
 * sent it. Only its hash is kept on the server, under the state's. Its name
 * ends in part of the state's hash, so a browser can have several sign ins
 * going at once, as it can for any provider.
 *
 * The POST (hold()) is only taken with the cookie the state was started
 * with. What it carries is kept in the cache for HOLD_FOR seconds under a
 * one-time key, and the browser is sent on with a 303 to the callback's URL
 * with that key, a top-level GET that brings the session cookie. There
 * (received()) the key is redeemed once, only with the same cookie, and
 * what it held moves into the browser's session, encrypted, under the key:
 * a callback the purpose's checks send away first (to confirm it's the
 * user, to sign in, or a 429) comes back to the same URL and finds it
 * there, and only there. complete() takes it from the session for good.
 * The callback then finishes as one sent back in the query string does: the
 * state has to be in this browser's session, the nonce in the ID token,
 * and so on. A code an attacker posts from their own sign in carries a
 * state this browser's session doesn't have, so it can never finish one
 * here, even with the cookie planted.
 *
 * The session is never started for the POST: a session cookie sent back
 * with it would replace the one the browser holds, and lose the state.
 */
class CallbackBindings
{
    /**
     * Seconds a held callback waits for the browser to come back for it,
     * which it does at once, following the 303.
     */
    public const int HOLD_FOR = 60;

    /**
     * The query parameter the 303 names the held callback with.
     */
    public const string KEY = 'resume';

    /**
     * The cookie's name before its prefix and the state's part, unless
     * keyring.sso.cookie names it. It says what it's for, not what set it.
     */
    public const string COOKIE = 'sso_binding';

    /**
     * Where redeemed callbacks wait in the session, and how many at most:
     * each new one past that takes the place of the oldest.
     */
    protected const string SESSION_KEY = 'keyring.sso_resumed';

    protected const int MAX = 5;

    /**
     * What a provider posts back that the callback reads, and nothing else:
     * Apple's first sign in adds "user", the name and address the user
     * shared.
     */
    protected const array FIELDS = ['code', 'state', 'error', 'error_description', 'iss', 'user'];

    /**
     * The longest a posted field may be. Codes and states are far shorter,
     * and Apple's "user" is a name and an address.
     */
    protected const int LONGEST = 8 * 1024;

    public function __construct(
        protected CacheFactory $cache,
    ) {}

    /**
     * Give the browser the cookie for a sign in it's starting, and keep its
     * hash under the request's state until the request would expire.
     */
    public function bind(AuthorizationRequest $request): void
    {
        $value = Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $seconds = max(1, $request->expiresAt - now()->getTimestamp());

        $this->store()->put($this->bindingKey($request->state), [
            'provider' => $request->provider,
            'redirect_uri' => $request->redirectUri,
            'binding' => hash('sha256', $value),
        ], $seconds + 1);

        Cookie::queue($this->cookie($request->state, $request->redirectUri, $value, now()->getTimestamp() + $seconds));
    }

    /**
     * Take what the provider posted to the callback of $provider, when the
     * browser brings the cookie its state was started with: the URL to send
     * the browser on to, with the one-time key. Otherwise null. Either way,
     * a state is only held once.
     */
    public function hold(Request $post, string $provider): ?string
    {
        $fields = $this->fields($post);
        $state = $fields['state'] ?? null;

        if ($state === null) {
            return null;
        }

        $bound = $this->store()->pull($this->bindingKey($state));
        $cookie = $post->cookie($this->cookieName($state));

        if (! is_array($bound) || ($bound['provider'] ?? null) !== $provider || ! is_string($bound['binding'] ?? null) || ! is_string($bound['redirect_uri'] ?? null)
            || ! is_string($cookie) || ! hash_equals($bound['binding'], hash('sha256', $cookie))) {
            return null;
        }

        $key = Base64UrlSafe::encodeUnpadded(random_bytes(32));

        $this->store()->put($this->heldKey($key), [
            'provider' => $provider,
            'binding' => $bound['binding'],
            'fields' => $fields,
        ], static::HOLD_FOR);

        return $bound['redirect_uri'].(str_contains($bound['redirect_uri'], '?') ? '&' : '?').http_build_query([static::KEY => $key], '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * What the provider posted, for the browser that comes back with its
     * one-time key: from the session, where an earlier visit with the key
     * moved it, or else redeemed from the cache, once, within HOLD_FOR,
     * with the cookie the POST brought, and then moved into the session.
     * Null for anything else, and for a callback without a key.
     *
     * @return array<string, string>|null
     */
    public function received(Request $callback, string $provider): ?array
    {
        $key = $this->key($callback);

        if ($key === null) {
            return null;
        }

        $resumed = $this->resumed();
        $kept = $resumed[hash('sha256', $key)] ?? null;

        if ($kept !== null) {
            return $kept['provider'] === $provider ? $kept['fields'] : null;
        }

        $fields = $this->redeem($callback, $provider, $key);

        if ($fields !== null) {
            $resumed[hash('sha256', $key)] = ['provider' => $provider, 'fields' => $fields, 'expires_at' => Duration::fromNow(config('keyring.sso.request_for'))->getTimestamp()];
            $this->session()->put(static::SESSION_KEY, array_slice($resumed, -static::MAX, preserve_keys: true));
        }

        return $fields;
    }

    /**
     * Take the callback's held fields out of the session, once complete()
     * has read them: its state is spent either way.
     */
    public function forget(Request $callback): void
    {
        $key = $this->key($callback);
        $resumed = $this->resumed();

        if ($key === null || ! isset($resumed[hash('sha256', $key)])) {
            return;
        }

        unset($resumed[hash('sha256', $key)]);

        $resumed === [] ? $this->session()->forget(static::SESSION_KEY) : $this->session()->put(static::SESSION_KEY, $resumed);
    }

    /**
     * The binding cookie's name for a sign in, from its state: the name
     * keyring.sso.cookie gives, or COOKIE, and the start of the state's
     * hash. Prefixed where the app is served over HTTPS so that a page sent
     * over plain HTTP can't set it. Kept to a path, it can't have the
     * "__Host-" prefix.
     */
    public function cookieName(string $state): string
    {
        $name = config('keyring.sso.cookie');

        return (Cookies::secure() ? '__Secure-' : '').(is_string($name) && $name !== '' ? $name : static::COOKIE).'_'.substr(hash('sha256', $state), 0, 16);
    }

    /**
     * Redeem the key from the cache, once, for the browser with the cookie
     * the POST brought, which is then taken back. Nothing is written for a
     * key that holds nothing.
     *
     * @return array<string, string>|null
     */
    protected function redeem(Request $callback, string $provider, string $key): ?array
    {
        $held = $this->store()->get($this->heldKey($key));

        if (! is_array($held) || ! is_array($held['fields'] ?? null) || ! is_string($held['fields']['state'] ?? null)) {
            return null;
        }

        $name = $this->cookieName($held['fields']['state']);
        $cookie = $callback->cookie($name);

        if ($cookie !== null) {
            Cookie::queue($this->cookie($held['fields']['state'], $callback->url(), '', 1));
        }

        // Two requests with one key both find it before either forgets it,
        // so the key is claimed first: only one of them goes on.
        if (! $this->store()->add($this->heldKey($key).':claimed', true, static::HOLD_FOR + 1)) {
            return null;
        }

        $this->store()->forget($this->heldKey($key));

        if (($held['provider'] ?? null) !== $provider || ! is_string($held['binding'] ?? null)
            || ! is_string($cookie) || ! hash_equals($held['binding'], hash('sha256', $cookie))) {
            return null;
        }

        return array_filter($held['fields'], is_string(...));
    }

    protected function key(Request $callback): ?string
    {
        $key = $callback->query(static::KEY);

        return is_string($key) && $key !== '' && strlen($key) <= 64 ? $key : null;
    }

    /**
     * The callbacks redeemed in this session, by their key's hash, that
     * haven't expired.
     *
     * @return array<string, array{provider: string, fields: array<string, string>}>
     */
    protected function resumed(): array
    {
        $resumed = [];

        foreach ($this->session()->get(static::SESSION_KEY) ?? [] as $hash => $kept) {
            if (is_array($kept) && is_string($kept['provider'] ?? null) && is_array($kept['fields'] ?? null) && ($kept['expires_at'] ?? 0) >= now()->getTimestamp()) {
                $resumed[(string) $hash] = ['provider' => $kept['provider'], 'fields' => array_filter($kept['fields'], is_string(...)), 'expires_at' => $kept['expires_at']];
            }
        }

        return $resumed;
    }

    /**
     * @return array<string, string>
     */
    protected function fields(Request $post): array
    {
        $fields = [];

        foreach (static::FIELDS as $field) {
            $value = $post->request->get($field);

            if (is_string($value) && $value !== '' && strlen($value) <= static::LONGEST) {
                $fields[$field] = $value;
            }
        }

        return $fields;
    }

    /**
     * The cookie: SameSite=None, which a browser only takes when it's
     * Secure, for the callback's path alone, and for this host alone. It's
     * made here rather than with Cookie::make(), which would give it
     * session.domain, and so to every subdomain. $expires is a timestamp,
     * one in the past taking it back.
     */
    protected function cookie(string $state, string $callback, #[\SensitiveParameter] string $value, int $expires): SymfonyCookie
    {
        $path = parse_url($callback, PHP_URL_PATH);

        return new SymfonyCookie(
            $this->cookieName($state),
            $value,
            $expires,
            is_string($path) && $path !== '' ? $path : '/',
            null,
            true,
            true,
            false,
            SymfonyCookie::SAMESITE_NONE,
        );
    }

    protected function bindingKey(string $state): string
    {
        return 'keyring:sso:binding:'.hash('sha256', $state);
    }

    protected function heldKey(string $key): string
    {
        return 'keyring:sso:held:'.hash('sha256', $key);
    }

    protected function session(): EncryptedSession
    {
        return app(EncryptedSession::class);
    }

    protected function store(): Repository
    {
        return $this->cache->store(config('cache.limiter'));
    }
}
