<?php

declare(strict_types=1);

namespace Keyring\Sessions;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Http\Request;

/**
 * The session IDs Keyring has just replaced, remembered for a few minutes.
 *
 * A browser sends requests together, such as the login page asking for its
 * passkey options while the password form signs in. Signing in gives the
 * session a new ID and destroys the old one. A request that came with the
 * old ID and finishes later would save its copy of the session under that
 * ID again and send the browser its cookie, and the browser would be back
 * in the session from before: signed out, or with no sign in waiting for
 * its second factor. Laravel saves the session at the end of every request,
 * whatever the request did with it, so the request doesn't have to have
 * changed anything to do that.
 *
 * So the old ID is remembered here when Keyring replaces it, and Keyring's
 * routes neither save a session under a replaced ID nor send its cookie
 * (SkipReplacedSessionSave, SkipReplacedSessionCookie). The browser keeps
 * the new one.
 *
 * Kept in the rate limiter's store, like a spent WebAuthn challenge, for
 * longer than a request waits for the session lock.
 */
class ReplacedSessions
{
    public const int REMEMBER_FOR = 300;

    public function __construct(
        protected CacheFactory $cache,
    ) {}

    /**
     * Give the request's session a new ID and destroy the old one, as
     * regenerate(true) does, remembering the ID the browser sent.
     */
    public function regenerate(Request $request): void
    {
        $request->session()->regenerate(true);

        $this->replace($request);
    }

    /**
     * Empty the request's session and give it a new ID, as invalidate()
     * does, remembering the ID the browser sent.
     */
    public function invalidate(Request $request): void
    {
        $request->session()->invalidate();

        $this->replace($request);
    }

    /**
     * Remember the ID the browser sent with this request as replaced. It's
     * the one the browser's other requests carry. The session may have had
     * another since, the guard gives it one as it signs in, but no other
     * request knows that one.
     */
    public function replace(Request $request): void
    {
        $id = $request->cookies->get($request->session()->getName());

        if (is_string($id) && $id !== '' && $id !== $request->session()->getId()) {
            $this->remember($id);
        }
    }

    /**
     * Whether Keyring replaced the session with this ID in the last few
     * minutes. A cache that's down is reported, and the session is saved
     * as Laravel would save it.
     */
    public function replaced(string $id): bool
    {
        return rescue(fn () => $this->store()->has($this->key($id)), false);
    }

    /**
     * After the session has its new ID, and never in its way: a cache that's
     * down is reported, and the session is replaced all the same.
     */
    protected function remember(string $id): void
    {
        rescue(fn () => $this->store()->put($this->key($id), true, static::REMEMBER_FOR));
    }

    /**
     * The rate limiter's own store, asked for when a session is replaced and
     * never while the app boots.
     */
    protected function store(): Repository
    {
        return $this->cache->store(config('cache.limiter'));
    }

    /**
     * Hashed, so the cache holds no session IDs.
     */
    protected function key(string $id): string
    {
        return 'keyring:replaced-session:'.hash('sha256', $id);
    }
}
