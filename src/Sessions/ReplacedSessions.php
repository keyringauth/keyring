<?php

declare(strict_types=1);

namespace Keyring\Sessions;

use Illuminate\Auth\SessionGuard;
use Illuminate\Container\Attributes\Singleton;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Log;
use Keyring\KeyringManager;

/**
 * The session IDs Keyring has just replaced, remembered for a few minutes,
 * with when.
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
 * So the ID the browser sent is remembered here when Keyring replaces it,
 * before the old session is destroyed, and a request that was sent with it
 * before then, or a few seconds after (SENT_WITHIN), saves no session and
 * sends none of its cookies (SkipReplacedSessionSave,
 * SkipReplacedSessionCookie). The browser keeps the new one. A request sent
 * later with the replaced ID, by a browser that never got the new one, is
 * given a fresh ID instead, as Laravel gives one to an ID it doesn't know.
 *
 * Kept in the rate limiter's store, like a spent WebAuthn challenge, for
 * longer than a request waits for the session lock. One for the process,
 * so a route that has the middleware where they can't work is only logged
 * once.
 */
#[Singleton]
class ReplacedSessions
{
    /**
     * How long, in seconds, a replaced ID is remembered.
     */
    public const int REMEMBER_FOR = 300;

    /**
     * How long, in seconds, after the ID was replaced a request that comes
     * with it still counts as one sent before then: one the browser had sent
     * already and the server hadn't started on yet, or one a server whose
     * clock is a little behind started.
     */
    public const int SENT_WITHIN = 10;

    /**
     * The request attribute SkipReplacedSessionCookie notes the time a
     * request started at under. SkipReplacedSessionSave does nothing on a
     * request without it.
     */
    public const string STARTED = 'keyring.replaced_sessions.started';

    /**
     * The request attribute that holds the IDs this request has remembered,
     * each with whether it was the first to.
     */
    protected const string REPLACED = 'keyring.replaced_sessions.replaced';

    protected bool $warned = false;

    public function __construct(
        protected CacheFactory $cache,
    ) {}

    /**
     * Give the request's session a new ID and destroy the old one, as
     * regenerate(true) does, remembering the ID the browser sent first.
     */
    public function regenerate(Request $request): void
    {
        $this->replace($request);

        $request->session()->regenerate(true);
    }

    /**
     * Empty the request's session and give it a new ID, as invalidate()
     * does, remembering the ID the browser sent first.
     */
    public function invalidate(Request $request): void
    {
        $this->replace($request);

        $request->session()->invalidate();
    }

    /**
     * Remember the ID the browser sent with this request as replaced, ahead
     * of whatever replaces it, so no request can read the session's end
     * before the ID is remembered. It's the one the browser's other requests
     * carry. The session may have had another since, the guard gives it one
     * as it signs in, but no other request knows that one.
     *
     * The first request to remember an ID is the one that replaced it, and
     * is saved as usual. Any other that tries later, such as one sent
     * alongside that signs the browser out again, came with a session that
     * had already been replaced.
     */
    public function replace(Request $request): void
    {
        $id = $this->sentId($request);

        if ($id === null || array_key_exists($id, $this->replacedBy($request))) {
            return;
        }

        $first = rescue(fn () => $this->store()->add($this->key($id), Date::now()->getTimestamp(), static::REMEMBER_FOR), false) === true;

        // On the request the app is serving too: the one given here may be
        // a copy, like a form request.
        $served = app('request');

        foreach ($served !== $request ? [$request, $served] : [$request] as $each) {
            $each->attributes->set(self::REPLACED, [...$this->replacedBy($each), $id => $first]);
        }
    }

    /**
     * The session ID the browser sent, if it sent one.
     */
    public function sentId(Request $request): ?string
    {
        $id = $request->cookies->get($request->session()->getName());

        return is_string($id) && $id !== '' ? $id : null;
    }

    /**
     * When Keyring replaced the session with this ID, in the last few
     * minutes, if it did. A cache that's down is reported, and the session
     * is saved as Laravel would save it.
     */
    public function replacedAt(string $id): ?int
    {
        $at = rescue(fn () => $this->store()->get($this->key($id)));

        return is_int($at) ? $at : null;
    }

    /**
     * Whether this request was sent before its session ID was replaced at
     * that time, by another request.
     */
    public function sentBefore(Request $request, int $replacedAt): bool
    {
        $started = $request->attributes->get(self::STARTED);

        return is_int($started) && $started < $replacedAt + static::SENT_WITHIN
            && ! ($this->replacedBy($request)[(string) $this->sentId($request)] ?? false);
    }

    /**
     * Whether the session holds someone signed in on Keyring's guard.
     */
    public function signedIn(Session $session): bool
    {
        $guard = app(KeyringManager::class)->guard();

        return $guard instanceof SessionGuard && $session->has($guard->getName());
    }

    /**
     * Keep a "remember me" cookie from signing this request in: a session
     * it found empty was replaced while it was on its way.
     */
    public function ignoreRecaller(Request $request): void
    {
        $guard = app(KeyringManager::class)->guard();

        if ($guard instanceof SessionGuard) {
            $request->cookies->remove($guard->getRecallerName());
        }
    }

    /**
     * The cookies an answer to a request sent with a replaced session
     * mustn't give the browser: the session's own and its XSRF token, and
     * the "remember me" ones, any of which would undo what the request that
     * replaced it gave the browser.
     *
     * @return list<string>
     */
    public function cookies(Request $request): array
    {
        $guard = app(KeyringManager::class)->guard();
        $remember = app(Sessions::class)->rememberCookie();

        return array_values(array_unique(array_filter([
            $request->session()->getName(),
            'XSRF-TOKEN',
            $guard instanceof SessionGuard ? $guard->getRecallerName() : null,
            $remember,
            (string) preg_replace('/^__(Host|Secure)-/', '', $remember),
        ])));
    }

    /**
     * Say once, in the log, that a route has the two middleware somewhere
     * they can't do anything, such as inside a session middleware of its
     * own that Laravel's middleware priority can't see.
     */
    public function misplaced(Request $request, string $middleware): void
    {
        if ($this->warned) {
            return;
        }

        $this->warned = true;

        Log::warning("Keyring's {$middleware} has to run either side of Laravel's StartSession, which this route starts somewhere else, so requests to it that overlap a sign in can still undo it. See \"Requests That Overlap a Sign In\" in Keyring's docs.", [
            'route' => $request->route()?->getName() ?? $request->path(),
        ]);
    }

    /**
     * The IDs this request has remembered, each with whether it was the
     * first to.
     *
     * @return array<string, bool>
     */
    protected function replacedBy(Request $request): array
    {
        $replaced = $request->attributes->get(self::REPLACED);

        return is_array($replaced) ? $replaced : [];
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
