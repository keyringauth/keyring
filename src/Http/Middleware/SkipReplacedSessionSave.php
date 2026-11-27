<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Session\NullSessionHandler;
use Illuminate\Session\Store;
use Keyring\Sessions\ReplacedSessions;
use Symfony\Component\HttpFoundation\Response;

/**
 * Don't save a session another request has replaced since this one began.
 *
 * Runs straight inside Laravel's session middleware, by its place in the
 * middleware priority, so it looks once everything else is done with the
 * request, the auth middleware turning it away included, just before the
 * session is saved: by then a sign in that ran at the same time, or while
 * this request waited for the session lock, has replaced the ID. The
 * session is then saved nowhere, rather than bringing the old ID back with
 * this request's copy of it. A request that replaced the ID itself has a
 * new one, and is saved as usual.
 *
 * SkipReplacedSessionCookie, outside the session middleware, then keeps the
 * old ID's cookie from the browser. See ReplacedSessions.
 */
class SkipReplacedSessionSave
{
    public const string ATTRIBUTE = 'keyring.replaced_session';

    public function __construct(
        protected ReplacedSessions $replaced,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);

        $session = $request->hasSession() ? $request->session() : null;

        // The handler it had is put back once the session is saved, by
        // SkipReplacedSessionCookie: the store outlives the request in a
        // long-running process, such as under Octane.
        if ($session instanceof Store && $this->replaced->replaced($session->getId())) {
            $request->attributes->set(static::ATTRIBUTE, $session->getHandler());
            $session->setHandler(new NullSessionHandler);
        }

        return $response;
    }
}
