<?php

declare(strict_types=1);

namespace Keyring\Concerns;

use Closure;
use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Keyring\Sessions\BearerTokens;
use Keyring\Sessions\ReplacedSessions;
use Symfony\Component\HttpFoundation\Response;

/**
 * What Keyring's StartSession adds to Laravel's: a request doesn't save a
 * session another request replaced after it was sent, or send its cookies.
 * For a class that extends Laravel's StartSession, a package's say, where
 * extending Keyring's isn't an option. Each method calls Laravel's.
 *
 * It keeps nothing of a request's on the middleware, as Octane hands one
 * instance every request: what it notes goes on the request.
 *
 * As the session starts, it looks up the ID the browser sent. One that was
 * replaced a few seconds or more before this request started, by a browser
 * that never got the new one, is given a fresh, empty session, so nothing
 * the old one held comes back. One replaced just before, or while it ran,
 * isn't saved or sent back, and a "remember me" cookie doesn't sign it in.
 * The request that replaced the ID is saved as usual, and so is one that
 * gives its session a new ID itself, unless Keyring replaced the session
 * from under a signed-in copy of it, which would sign the browser out.
 *
 * As the request ends, an ID that changed without Keyring, with the app's
 * own regenerate() or a package's sign in, is remembered as replaced too.
 * That one only stops requests that keep the old ID, so it can't undo a
 * sign-out, a sign in or an impersonation another request makes, though
 * an ID Keyring replaced first can. See ReplacedSessions.
 *
 * A request with a bearer token (BearerTokens) has its session from the
 * token instead of the cookie, everything else as above, and gets its new
 * token in a header rather than cookies. One whose Authorization header
 * holds no token of the app's is a cookie request, unless it asks for a
 * token.
 *
 * With "overlapping_requests" off, it saves every session as Laravel's
 * does, and only the bearer tokens are its own.
 *
 * @mixin StartSession
 */
trait SkipsReplacedSessions
{
    /**
     * Handle an incoming request, noting when it started, before it waits
     * for the session lock.
     *
     * @param  Request  $request
     * @return mixed
     */
    public function handle($request, Closure $next)
    {
        // Only with "overlapping_requests" on: without it the session is
        // saved as Laravel's saves it, whatever replaced it.
        if (config('keyring.sessions.overlapping_requests')) {
            $request->attributes->set(ReplacedSessions::STARTED, Date::now()->getTimestamp());
        }

        $bearer = app(BearerTokens::class);

        if ($bearer->wanted($request)) {
            $bearer->open($request, $this->manager->driver());
        }

        $response = parent::handle($request, $next);
        $skipped = $request->attributes->get(ReplacedSessions::SKIPPED) === true;

        if (($skipped || BearerTokens::carries($request)) && $response instanceof Response) {
            $this->removeCookies($response, $request);
        }

        if (BearerTokens::carries($request) && $response instanceof Response) {
            $bearer->close($request, $response, $this->manager->driver(), saved: ! $skipped && $request->hasSession() && ! $request->isPrecognitive());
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
        $request->attributes->set(ReplacedSessions::KEYRING_STARTED, true);

        // An ID Laravel refused, and gave a new one in its place, is no one's.
        $sent = $request->cookies->get($session->getName());
        $sent = is_string($sent) && $sent === $session->getId() ? $sent : null;

        // With "overlapping_requests" off, as Laravel's, but for bearer
        // tokens: nothing looked up, noted or remembered.
        if (config('keyring.sessions.overlapping_requests')) {
            $found = $sent === null ? null : $this->replaced()->find($sent);

            $request->attributes->set(ReplacedSessions::SENT, $sent);
            $request->attributes->set(ReplacedSessions::SIGNED_IN, $this->replaced()->signedIn($session));

            if ($found !== null) {
                $this->startReplaced($request, $session, $found);
            }
        }

        // A bearer request proved the session with its token, carries none
        // of the cookies a forged request would ride on, and a browser can't
        // add the header to another site's request without asking first
        // (CORS), so it passes Laravel's CSRF check: the token check with
        // the session's token, and the origin-only check with
        // Sec-Fetch-Site, which a client on another site or an app never
        // sends as same-origin.
        if (BearerTokens::carries($request)) {
            $request->attributes->set(BearerTokens::SENT, $sent);
            $request->headers->set('X-CSRF-TOKEN', $session->token());
            $request->headers->set('Sec-Fetch-Site', 'same-origin');
        }

        return $session;
    }

    /**
     * A session started with an ID that was replaced.
     *
     * @param  array{at: int, keyring: bool, open: bool}  $found
     */
    protected function startReplaced(Request $request, Session $session, array $found): void
    {
        if ($this->replaced()->sentBefore($request, $found)) {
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
    }

    /**
     * Save the session, unless another request has replaced it since this
     * one was sent.
     *
     * @param  Request  $request
     */
    protected function saveSession($request)
    {
        if (! config('keyring.sessions.overlapping_requests') || $this->shouldSave($request)) {
            parent::saveSession($request);

            return;
        }

        $request->attributes->set(ReplacedSessions::SKIPPED, true);
    }

    /**
     * Whether to save the session, looking last, once everything else is
     * done with the request, the auth middleware turning it away included.
     */
    protected function shouldSave(Request $request): bool
    {
        // Another request hands the browser its session. Its answer may
        // reach the browser first, so this one's cookies would replace it.
        if ($request->attributes->get(ReplacedSessions::LEFT) === true) {
            return false;
        }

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

        // This request replaced it.
        if ($replaced->settle($request, $sent, $current)) {
            return true;
        }

        // Looked up again, though it was found as the session started: a
        // rotation that failed may have forgotten it since.
        $found = $replaced->find($sent);

        if ($found === null) {
            return true;
        }

        // Replaced by another request: never saved under the old ID again.
        if ($current === $sent) {
            return false;
        }

        // A new ID of its own, which nothing else has. Unless Keyring
        // replaced the session from under a signed-in copy that then signed
        // itself out, say, which would sign the browser out.
        return ! ($found['keyring'] && $request->attributes->get(ReplacedSessions::SIGNED_IN) === true && $replaced->sentBefore($request, $found));
    }

    /**
     * Take off the cookies that would put the browser back in the session
     * from before: the session's, its XSRF token, and "remember me". A
     * bearer answer sets no guard's "remember me" cookie. Which it is goes
     * by the request being handled, which can be another than the
     * container's, in a sub-request say. Without it, from a caller that
     * doesn't pass one, it goes by the container's.
     */
    protected function removeCookies(Response $response, ?Request $request = null): void
    {
        $names = BearerTokens::carries($request ?? request())
            ? app(BearerTokens::class)->cookies($this->manager->driver())
            : $this->replaced()->cookies($this->manager->driver());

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

    /**
     * Keyring's record of replaced session IDs.
     */
    protected function replaced(): ReplacedSessions
    {
        return app(ReplacedSessions::class);
    }
}
