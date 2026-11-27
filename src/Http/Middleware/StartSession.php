<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Illuminate\Session\Middleware\StartSession as BaseStartSession;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Keyring\Sessions\ReplacedSessions;
use Symfony\Component\HttpFoundation\Response;

/**
 * Laravel's session middleware, except that a request doesn't save a
 * session another request replaced after it was sent, or send its cookies.
 *
 * Keyring binds it in place of Laravel's StartSession, so every route that
 * starts the session gets it: the "web" group, Sanctum's stateful API, and
 * any package that lists StartSession. Everything else is Laravel's own:
 * the session lock, garbage collection, how the session starts and the
 * cookie it sends. It keeps nothing of a request's on itself, as Octane
 * hands one instance every request: what it notes goes on the request.
 *
 * As the session starts, it looks up the ID the browser sent. One that was
 * replaced a few seconds or more before this request started, by a browser
 * that never got the new one, is given a fresh, empty session, so nothing
 * the old one held comes back. One replaced just before, or while it ran,
 * isn't saved or sent back, and a "remember me" cookie doesn't sign it in.
 * The request that replaced the ID is saved as usual, and so is one that
 * gives its session a new ID itself, unless Keyring replaced the session
 * from under a signed-in copy of it, which would sign the browser out. See
 * ReplacedSessions.
 *
 * As the request ends, an ID that changed without Keyring, with the app's
 * own regenerate() or a package's sign in, is remembered as replaced too.
 * That one only stops requests that keep the old ID, so it can't undo a
 * sign-out, a sign in or an impersonation another request makes.
 *
 * To change how the session starts, extend this class rather than
 * Laravel's, and bind it as Laravel's StartSession. Keyring leaves an app's
 * own subclass of Laravel's alone, and logs a warning that it does.
 */
class StartSession extends BaseStartSession
{
    /**
     * The request attribute that says the session wasn't saved.
     */
    public const string SKIPPED = 'keyring.replaced_sessions.skipped';

    /**
     * The request attribute that holds the session's replacement found as
     * it started, and whether someone was signed in then.
     */
    protected const string FOUND = 'keyring.replaced_sessions.found';

    /**
     * Handle an incoming request, noting when it started, before it waits
     * for the session lock.
     *
     * @param  Request  $request
     */
    public function handle($request, Closure $next): mixed
    {
        $request->attributes->set(ReplacedSessions::STARTED, Date::now()->getTimestamp());

        $response = parent::handle($request, $next);

        if ($request->attributes->get(self::SKIPPED) === true && $response instanceof Response) {
            $this->removeCookies($response);
        }

        return $response;
    }

    /**
     * Start the session, then look up the ID the browser sent with it.
     *
     * @param  Session  $session
     * @return Session
     */
    protected function startSession(Request $request, $session)
    {
        $session = parent::startSession($request, $session);

        // An ID Laravel refused, and gave a new one in its place, is no one's.
        $sent = $request->cookies->get($session->getName());
        $sent = is_string($sent) && $sent === $session->getId() ? $sent : null;
        $found = $sent === null ? null : $this->replaced()->find($sent);

        $request->attributes->set(ReplacedSessions::SENT, $sent);
        $request->attributes->set(self::FOUND, ['found' => $found, 'signedIn' => $this->replaced()->signedIn($session)]);

        if ($found === null) {
            return $session;
        }

        if ($this->replaced()->sentBefore($request, $found['at'])) {
            // Its session was destroyed on its way, or is a copy that will
            // be saved nowhere: a "remember me" cookie mustn't sign it in
            // under an ID of its own.
            $this->replaced()->ignoreRecaller($request);
        } else {
            // Sent later, by a browser that never got the new ID: a fresh,
            // empty session, so nothing the old one held comes back, the
            // browser's own copy of a cookie session included.
            $session->invalidate();
            $session->regenerateToken();
        }

        return $session;
    }

    /**
     * Save the session, unless another request has replaced it since this
     * one was sent.
     *
     * @param  Request  $request
     */
    protected function saveSession($request)
    {
        if ($this->shouldSave($request)) {
            parent::saveSession($request);

            return;
        }

        $request->attributes->set(self::SKIPPED, true);
    }

    /**
     * Whether to save the session, looking last, once everything else is
     * done with the request, the auth middleware turning it away included.
     */
    protected function shouldSave(Request $request): bool
    {
        $replaced = $this->replaced();
        $sent = $replaced->sentId($request);
        $current = $this->manager->driver()->getId();

        if ($sent === null) {
            return true;
        }

        // An ID changed without Keyring. One Keyring replaced is remembered
        // already, before the old session was destroyed.
        if ($current !== $sent) {
            $replaced->remember($request, $sent, keyring: false);
        }

        /** @var array{found: array{at: int, keyring: bool}|null, signedIn: bool} $started */
        $started = $request->attributes->get(self::FOUND);
        $found = $started['found'] ?? $replaced->find($sent);

        if ($found === null || $replaced->replacedFirst($request, $sent) === true) {
            return true;
        }

        // Replaced by another request: never saved under the old ID again.
        if ($current === $sent) {
            return false;
        }

        // A new ID of its own, which nothing else has. Unless Keyring
        // replaced the session from under a signed-in copy that then signed
        // itself out, say, which would sign the browser out.
        return ! ($found['keyring'] && $started['signedIn'] && $replaced->sentBefore($request, $found['at']));
    }

    /**
     * Take off the cookies that would put the browser back in the session
     * from before: the session's, its XSRF token, and "remember me".
     */
    protected function removeCookies(Response $response): void
    {
        $names = $this->replaced()->cookies($this->manager->driver());

        // Each with the path and domain it was set with: Symfony keeps a
        // cookie with an empty path under "/".
        foreach ($response->headers->getCookies() as $cookie) {
            if (in_array($cookie->getName(), $names, true)) {
                $response->headers->removeCookie($cookie->getName(), $cookie->getPath(), $cookie->getDomain());
            }
        }

        // And those queued for the cookie middleware outside this one.
        foreach ($names as $name) {
            Cookie::unqueue($name);
        }
    }

    protected function replaced(): ReplacedSessions
    {
        return app(ReplacedSessions::class);
    }
}
