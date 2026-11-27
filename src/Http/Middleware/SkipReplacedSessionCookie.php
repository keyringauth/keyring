<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Session\Store;
use SessionHandlerInterface;
use Symfony\Component\HttpFoundation\Response;

/**
 * Don't send the cookie of a session another request has replaced.
 *
 * Laravel's session middleware sends the session cookie with every answer,
 * and the CSRF middleware the XSRF-TOKEN cookie made from it. For a session
 * SkipReplacedSessionSave found replaced, both would put the browser back in
 * the session from before, after it got the new one. This runs outside the
 * session middleware, by its place in the middleware priority, so it sees
 * those cookies and takes them off. The browser keeps what it has.
 */
class SkipReplacedSessionCookie
{
    public function handle(Request $request, Closure $next): Response
    {
        try {
            $response = $next($request);
        } finally {
            $handler = $request->attributes->get(SkipReplacedSessionSave::ATTRIBUTE);
            $session = $handler instanceof SessionHandlerInterface ? $request->session() : null;

            // The session's own handler back, now that the session is saved.
            if ($session instanceof Store) {
                $session->setHandler($handler);
            }
        }

        if ($session instanceof Store) {
            $path = config('session.path');
            $domain = config('session.domain');

            foreach ([$session->getName(), 'XSRF-TOKEN'] as $name) {
                $response->headers->removeCookie($name, is_string($path) ? $path : '/', is_string($domain) ? $domain : null);
            }
        }

        return $response;
    }
}
