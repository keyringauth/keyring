<?php

declare(strict_types=1);

namespace Keyring\Sso;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cookie;
use Keyring\Support\Cookies;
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
 * sent it. Only its hash is kept on the server, under the state's.
 *
 * The POST (hold()) is only taken with the cookie the state was started
 * with. What it carries is kept in the cache for HOLD_FOR seconds under a
 * one-time key, and the browser is sent on with a 303 to the callback's URL
 * with that key, a top-level GET that brings the session cookie. There
 * (redeem()) the key works once, only with the same cookie, and the
 * callback then finishes as one sent back in the query string does: the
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

        Cookie::queue($this->cookie($request->provider, $request->redirectUri, $value, (int) ceil($seconds / 60)));
    }

    /**
     * Take what the provider posted to the callback of $provider, when the
     * browser brings the cookie its state was started with: the URL to send
     * the browser on to, with the one-time key. Otherwise the callback's URL
     * with nothing, where the session then says what the sign in was for,
     * and why it failed. Either way, a state is only held once.
     */
    public function hold(Request $post, string $provider): ?string
    {
        $fields = $this->fields($post);
        $state = $fields['state'] ?? null;
        $bound = $state === null ? null : $this->store()->pull($this->bindingKey($state));
        $cookie = $post->cookie($this->cookieName($provider));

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
     * one-time key and the cookie the POST brought: once, within HOLD_FOR,
     * and for $provider. Null for anything else. The cookie is done with
     * either way, so it's taken back.
     *
     * @return array<string, string>|null
     */
    public function redeem(Request $callback, string $provider): ?array
    {
        $key = $callback->query(static::KEY);
        $cookie = $callback->cookie($this->cookieName($provider));

        if ($cookie !== null) {
            Cookie::queue($this->cookie($provider, $callback->url(), '', -2628000));
        }

        if (! is_string($key) || $key === '' || strlen($key) > 64) {
            return null;
        }

        // Two requests with one key both find it before either forgets it,
        // so the key is claimed first: only one of them goes on.
        if (! $this->store()->add($this->heldKey($key).':claimed', true, static::HOLD_FOR + 1)) {
            return null;
        }

        $held = $this->store()->pull($this->heldKey($key));

        if (! is_array($held) || ($held['provider'] ?? null) !== $provider || ! is_string($held['binding'] ?? null) || ! is_array($held['fields'] ?? null)
            || ! is_string($cookie) || ! hash_equals($held['binding'], hash('sha256', $cookie))) {
            return null;
        }

        return array_filter($held['fields'], is_string(...));
    }

    /**
     * The binding cookie's name for a provider: Keyring's, prefixed where the
     * app is served over HTTPS so that a page sent over plain HTTP can't
     * set it. Kept to a path, it can't have the "__Host-" prefix.
     */
    public function cookieName(string $provider): string
    {
        return (Cookies::secure() ? '__Secure-' : '').'keyring_sso_'.$provider;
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
     * Secure, for the callback's path alone, and for this host alone (no
     * domain).
     */
    protected function cookie(string $provider, string $callback, #[\SensitiveParameter] string $value, int $minutes): SymfonyCookie
    {
        $path = parse_url($callback, PHP_URL_PATH);

        return Cookie::make(
            $this->cookieName($provider),
            $value,
            $minutes,
            path: is_string($path) && $path !== '' ? $path : '/',
            secure: true,
            httpOnly: true,
            sameSite: 'none',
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

    protected function store(): Repository
    {
        return $this->cache->store(config('cache.limiter'));
    }
}
