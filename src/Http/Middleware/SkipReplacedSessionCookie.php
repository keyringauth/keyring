<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Keyring\Sessions\ReplacedSessions;
use SessionHandlerInterface;
use Symfony\Component\HttpFoundation\Response;

/**
 * Don't send the cookies of a session another request has replaced.
 *
 * Laravel's session middleware sends the session cookie with every answer,
 * and the CSRF middleware the XSRF-TOKEN cookie made from it. For a session
 * SkipReplacedSessionSave found replaced, both would put the browser back in
 * the session from before, after it got the new one, and so could the
 * "remember me" cookies a sign-out takes back. This runs outside the session
 * middleware, by its place in the middleware priority, so it sees those
 * cookies and takes them off. The browser keeps what it has.
 *
 * It also notes when the request started, before it waits for the session
 * lock: a request is only taken for one sent before its session was
 * replaced if it started before then, or within a few seconds of it.
 *
 * A session that has started by the time this runs, inside a session
 * middleware of the route's own like Sanctum's for a stateful API, is out
 * of its reach. That's said once in the log, and the request is left as
 * Laravel would leave it.
 */
class SkipReplacedSessionCookie
{
    public function __construct(
        protected ReplacedSessions $replaced,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        if ($request->hasSession() && $request->session()->isStarted()) {
            $this->replaced->misplaced($request, class_basename(static::class));

            return $next($request);
        }

        $request->attributes->set(ReplacedSessions::STARTED, Date::now()->getTimestamp());

        try {
            $response = $next($request);
        } finally {
            $handler = $request->attributes->get(SkipReplacedSessionSave::ATTRIBUTE);
            $session = $handler instanceof SessionHandlerInterface && $request->hasSession() ? $request->session() : null;

            // The session's own handler back, now that the session is saved.
            if ($session instanceof Store) {
                $session->setHandler($handler);
            }
        }

        if ($session instanceof Store) {
            $names = $this->replaced->cookies($request);

            // Each with the path and domain it was set with: Symfony keeps
            // a cookie with an empty path under "/".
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

        return $response;
    }
}
