<?php

declare(strict_types=1);

namespace Keyring\Sessions;

use Closure;
use Illuminate\Auth\SessionGuard;
use Illuminate\Cache\ArrayStore;
use Illuminate\Container\Attributes\Singleton;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Date;
use Keyring\Features;
use Keyring\KeyringManager;
use Throwable;

/**
 * The session IDs that have just been replaced, remembered for a few
 * minutes, with when, and whether Keyring replaced them.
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
 * So the ID the browser sent is remembered here when it's replaced, and
 * Keyring's StartSession middleware, which stands in for Laravel's, doesn't
 * save a request that was sent with it while the request replacing it
 * still runs (the record is open), or a few seconds after that request
 * answers (SENT_WITHIN), and sends none of its cookies. The browser keeps
 * the new one. A request sent later with the replaced ID, by a browser that never
 * got the new one, is given a fresh, empty session instead.
 *
 * Keyring remembers an ID it replaces itself before the old session is
 * destroyed (replace). An ID the app or another package changes, with
 * regenerate() or a sign in of its own, is remembered as that request ends
 * (StartSession), which leaves a request that reads the session in between
 * uncovered.
 *
 * Kept in the rate limiter's store, like a spent WebAuthn challenge, for
 * longer than a request waits for the session lock.
 */
#[Singleton]
class ReplacedSessions
{
    /**
     * How long, in seconds, a replaced ID is remembered.
     */
    public const int REMEMBER_FOR = 300;

    /**
     * How long, in seconds, after the request that replaced the ID answered
     * with the new cookie a request that comes with the old one still counts
     * as one sent before then: one the browser had sent already and the
     * server hadn't started on yet, or one a server whose clock is a little
     * behind started. While that request is still running, the record is
     * open, and every request with the old ID counts as sent before.
     */
    public const int SENT_WITHIN = 10;

    /**
     * How long, in seconds, a record Keyring opened stays open at most, in
     * case the request that opened it never gets to close it. One that is
     * still running after that lapses the same way.
     */
    public const int OPEN_FOR = 60;

    /**
     * The request attribute Keyring's StartSession notes the time a request
     * started at under, before it waits for the session lock. A request
     * without it doesn't count as sent before anything.
     */
    public const string STARTED = 'keyring.replaced_sessions.started';

    /**
     * The request attribute that holds the session ID the browser sent, as
     * the session started with it, or null. Nothing is remembered for a
     * request without one: one whose session Keyring's StartSession didn't
     * start, say, as with an app's own session middleware.
     */
    public const string SENT = 'keyring.replaced_sessions.sent';

    /**
     * The request attribute that says whether someone was signed in as the
     * session started.
     */
    public const string SIGNED_IN = 'keyring.replaced_sessions.signed_in';

    /**
     * The request attribute that says Keyring's StartSession started the
     * session, whether or not "overlapping_requests" is on.
     */
    public const string KEYRING_STARTED = 'keyring.replaced_sessions.keyring_started';

    /**
     * The request attribute that says the session wasn't saved.
     */
    public const string SKIPPED = 'keyring.replaced_sessions.skipped';

    /**
     * The request attribute that says the request left its session to
     * another of the browser's, which hands the browser the session it goes
     * on with: an impersonation another request ended first. It's neither
     * saved nor sent back, whatever ID it has now.
     */
    public const string LEFT = 'keyring.replaced_sessions.left';

    /**
     * The request attribute that holds the IDs this request has remembered,
     * each with whether it was the first to, and what it wrote.
     */
    protected const string REPLACED = 'keyring.replaced_sessions.replaced';

    /**
     * How often, in seconds, a store that's down is reported, at most.
     */
    protected const int REPORT_EVERY = 60;

    /**
     * When this process last reported the store being down. Under PHP-FPM
     * each request is a process of its own.
     */
    protected ?int $reportedAt = null;

    /**
     * Whether this process has looked at what kind of store it is.
     */
    protected bool $storeChecked = false;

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
     * Remember the ID the browser sent with this request as replaced by
     * Keyring, ahead of whatever replaces it, so no request can read the
     * session's end before the ID is remembered. It's the one the browser's
     * other requests carry. The session may have had another since, the
     * guard gives it one as it signs in, but no other request knows that
     * one.
     */
    public function replace(Request $request): void
    {
        // A request built afresh, as Livewire builds one for each update,
        // carries none of the served request's attributes.
        $id = $this->sentId($request) ?? $this->sentId(app('request'));

        if ($id !== null) {
            $this->remember($request, $id, keyring: true);
        } elseif (! $request->attributes->has(self::SENT) && ! app('request')->attributes->has(self::SENT) && config('keyring.sessions.overlapping_requests')) {
            // A session that Keyring's StartSession didn't start: one of
            // the app's own, or one made with new or instance().
            $this->warnOnce('unstarted', "Keyring replaced a session that its StartSession didn't start, so a request sent before a sign in, step-up or sign-out can still undo it. Bind a subclass of Keyring\\Http\\Middleware\\StartSession, or use Keyring\\Concerns\\SkipsReplacedSessions in yours. See \"Requests That Overlap a Sign In\" in Keyring's docs.");
        }

        // Bearer tokens are only read by Keyring's StartSession, with
        // "overlapping_requests" on or off.
        if (Features::enabled(Features::bearerTokens()) && ! $request->attributes->has(self::KEYRING_STARTED) && ! app('request')->attributes->has(self::KEYRING_STARTED)) {
            $this->warnOnce('unstarted-bearer', BearerTokens::UNSTARTED);
        }
    }

    /**
     * Remember this ID as replaced, once for the request. The first request
     * to remember an ID is the one that replaced it, and is saved as usual.
     * Any other that tries later, such as one sent alongside that signs the
     * browser out again, came with a session that had already been
     * replaced.
     */
    public function remember(Request $request, string $id, bool $keyring): void
    {
        // Once, whichever copy of the request it's handed.
        if ($this->replacedFirst($request, $id) !== null || $this->replacedFirst(app('request'), $id) !== null) {
            return;
        }

        // Keyring's are open until the request that replaced the ID answers
        // (settle). One the app made is remembered as that request answers,
        // so it's closed from the start.
        $record = ['at' => Date::now()->getTimestamp(), 'keyring' => $keyring, 'open' => $keyring, 'nonce' => bin2hex(random_bytes(8))];
        $first = $this->quietly(fn () => $this->store()->add($this->key($id), $record, static::REMEMBER_FOR), false) === true;

        $this->note($request, $id, ['first' => $first, ...$record]);
    }

    /**
     * As the request ends, whether it was the one that replaced the ID. If
     * it was, the record is closed: the few seconds a request sent
     * alongside counts as such run from now, as its answer leaves with the
     * new cookie. One that ran out while the request did is written again,
     * closed. An ID it remembered but that didn't change after all, as a
     * session handler whose destroy() threw leaves it, stays remembered,
     * closed, and the request isn't saved: another request may have
     * destroyed that session meanwhile, and saving would bring it back. A
     * record written since by another request, one that outlived the
     * first, is left alone.
     *
     * A record this request wrote counts as its own even when the store
     * didn't say it was written, as when the write timed out after it
     * landed: the nonce it was written with says whose it is.
     */
    public function settle(Request $request, string $id, string $current): bool
    {
        $noted = $this->replacedBy($request)[$id] ?? null;

        if ($noted === null) {
            return false;
        }

        $key = $this->key($id);
        $stored = $this->quietly(fn () => $this->store()->get($key), null);
        $ours = is_array($stored) && ($stored['nonce'] ?? null) === $noted['nonce'];

        if (! $noted['first'] && ! $ours) {
            return false;
        }

        $record = ['at' => Date::now()->getTimestamp(), 'keyring' => $noted['keyring'], 'open' => false, 'nonce' => $noted['nonce']];

        if ($current === $id) {
            if ($ours) {
                $this->quietly(fn () => $this->store()->put($key, $record, static::REMEMBER_FOR), null);
            }

            return false;
        }

        if ($stored === null) {
            $this->quietly(fn () => $this->store()->add($key, $record, static::REMEMBER_FOR), false);
        } elseif ($ours && ($stored['open'] ?? false) === true) {
            $this->quietly(fn () => $this->store()->put($key, $record, static::REMEMBER_FOR), null);
        }

        return true;
    }

    /**
     * Note that this request has remembered the ID, whether it was the
     * first to, and what it wrote. Only once (remember), so never over a
     * note that it was first.
     *
     * @param  array{first: bool, at: int, keyring: bool, open: bool, nonce: string}  $noted
     */
    protected function note(Request $request, string $id, array $noted): void
    {
        // On the request the app is serving too: the one given here may be
        // a copy, like a form request.
        $served = app('request');

        foreach ($served !== $request ? [$request, $served] : [$request] as $each) {
            $each->attributes->set(self::REPLACED, [...$this->replacedBy($each), $id => $noted]);
        }
    }

    /**
     * Whether this request was the first to remember the ID, or null if it
     * hasn't remembered it at all.
     */
    public function replacedFirst(Request $request, string $id): ?bool
    {
        return ($this->replacedBy($request)[$id] ?? null)['first'] ?? null;
    }

    /**
     * The session ID the browser sent, if the session started with it.
     */
    public function sentId(Request $request): ?string
    {
        $id = $request->attributes->get(self::SENT);

        return is_string($id) ? $id : null;
    }

    /**
     * When the session with this ID was replaced, in the last few minutes,
     * whether Keyring replaced it, and whether the request that did is
     * still running, if it was. A cache that's down is reported, at most
     * once a minute in each process, and the session is saved as Laravel
     * would save it.
     *
     * @return array{at: int, keyring: bool, open: bool}|null
     */
    public function find(string $id): ?array
    {
        $found = $this->quietly(fn () => $this->store()->get($this->key($id)), null);

        // Read back as it was written, by every store: Redis keeps a
        // serialized array, where it would give back a number as a string.
        return is_array($found) && is_int($found['at'] ?? null)
            ? ['at' => $found['at'], 'keyring' => ($found['keyring'] ?? null) === true, 'open' => ($found['open'] ?? null) === true]
            : null;
    }

    /**
     * Whether this request was sent before its session ID was replaced, as
     * this record says: while the request replacing it still runs, or
     * within a few seconds of its answer.
     *
     * @param  array{at: int, keyring: bool, open: bool}  $replaced
     */
    public function sentBefore(Request $request, array $replaced): bool
    {
        $started = $request->attributes->get(self::STARTED);

        if (! is_int($started)) {
            return false;
        }

        return $replaced['open'] && Date::now()->getTimestamp() < $replaced['at'] + static::OPEN_FOR
            || $started < $replaced['at'] + static::SENT_WITHIN;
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
    public function cookies(Session $session): array
    {
        $guard = app(KeyringManager::class)->guard();

        return array_values(array_filter([
            $session->getName(),
            'XSRF-TOKEN',
            $guard instanceof SessionGuard ? $guard->getRecallerName() : null,
            app(Sessions::class)->rememberCookie(),
        ]));
    }

    /**
     * The "remember me" cookies of every session guard the app configures,
     * Keyring's and any other: each signs a request in on its own guard.
     * A guard that can't be built is skipped, as it signs nothing in.
     *
     * @return list<string>
     */
    public function recallers(): array
    {
        $names = [];

        foreach (array_keys((array) config('auth.guards', [])) as $name) {
            try {
                $guard = Auth::guard((string) $name);
            } catch (Throwable) {
                continue;
            }

            if ($guard instanceof SessionGuard) {
                $names[] = $guard->getRecallerName();
            }
        }

        $keyring = app(KeyringManager::class)->guard();

        if ($keyring instanceof SessionGuard) {
            $names[] = $keyring->getRecallerName();
        }

        return array_values(array_unique($names));
    }

    /**
     * The IDs this request has remembered, each with whether it was the
     * first to, and what it wrote.
     *
     * @return array<string, array{first: bool, at: int, keyring: bool, open: bool, nonce: string}>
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
        $store = $this->cache->store(config('cache.limiter'));

        // An array store remembers for this process alone, where the
        // requests that overlap are served by others. Looked at once in a
        // process.
        if (! $this->storeChecked) {
            $this->storeChecked = true;

            if ($store->getStore() instanceof ArrayStore && ! app()->runningUnitTests()) {
                $this->warnOnce('array-limiter', "Keyring keeps replaced session IDs in the rate limiter's cache store, which is an array store, so other processes never see them and a request that overlaps a sign in can still undo it. Point cache.limiter at a store every server shares. See \"Requests That Overlap a Sign In\" in Keyring's docs.");
            }
        }

        return $store;
    }

    /**
     * Run something against the store, reporting a store that's down at
     * most once a minute in this process. Under PHP-FPM, where a process
     * serves one request, that's once per request rather than for every
     * look.
     */
    protected function quietly(Closure $callback, mixed $default): mixed
    {
        try {
            return $callback();
        } catch (Throwable $e) {
            $now = Date::now()->getTimestamp();

            if ($this->reportedAt === null || $now - $this->reportedAt >= static::REPORT_EVERY) {
                $this->reportedAt = $now;
                report($e);
            }

            return $default;
        }
    }

    /**
     * Log a warning once a day where the default cache store is shared by
     * every process, and otherwise once in each process.
     */
    protected function warnOnce(string $key, string $message): void
    {
        if (rescue(fn () => cache()->add('keyring:warned:'.$key, true, 86400), true, report: false)) {
            rescue(fn () => logger()->warning($message), report: false);
        }
    }

    /**
     * Hashed, so the cache holds no session IDs.
     */
    protected function key(string $id): string
    {
        return 'keyring:replaced-session:'.hash('sha256', $id);
    }
}
