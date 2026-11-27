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
 * Don't save a session another request replaced after this one was sent.
 *
 * Runs straight inside Laravel's session middleware, by its place in the
 * middleware priority. It looks the ID the browser sent up as the session
 * starts, and again once everything else is done with the request, the auth
 * middleware turning it away included, just before the session is saved:
 * by then a sign in that ran at the same time, or while this request waited
 * for the session lock, has replaced the ID. The session is then saved
 * nowhere, rather than bringing the old ID back with this request's copy of
 * it, or with a session this request gave a new ID of its own, by signing a
 * copy out, say. A request that finds its ID replaced as it starts isn't
 * signed in by a "remember me" cookie either. The request that replaced the
 * ID itself is saved as usual, and so is a guest that signs in on its own,
 * under a new ID nothing else has.
 *
 * A request sent with a replaced ID more than a few seconds after it was
 * replaced, by a browser that never got the new one, finds no session and
 * is given a fresh ID, which is saved as usual. Without that, Laravel would
 * bring the replaced ID back as a new, empty session.
 *
 * SkipReplacedSessionCookie, outside the session middleware, notes when the
 * request started, keeps the old ID's cookies from the browser, and puts
 * the session's own handler back. Without it, or with the session started
 * somewhere this can't see, this does nothing and says so once in the log.
 * See ReplacedSessions.
 */
class SkipReplacedSessionSave
{
    /**
     * The request attribute that holds the handler the session had, while a
     * NullSessionHandler stands in for it.
     */
    public const string ATTRIBUTE = 'keyring.replaced_session';

    public function __construct(
        protected ReplacedSessions $replaced,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $session = $request->hasSession() ? $request->session() : null;

        if (! $request->attributes->has(ReplacedSessions::STARTED) || ! $session instanceof Store || ! $session->isStarted()) {
            return $this->unwatched($request, $session, $next);
        }

        // No cookie, no session to have been replaced, and nothing to look up.
        $id = $this->replaced->sentId($request);
        $at = $id === null ? null : $this->replaced->replacedAt($id);
        $guest = ! $this->replaced->signedIn($session);

        if ($at !== null && $this->replaced->sentBefore($request, $at)) {
            // Sent before its ID was replaced: a "remember me" cookie
            // mustn't sign it in again under an ID of its own. A signed-in
            // copy, of a cookie session say, is saved nowhere from the
            // start. A guest is looked at again at the end, as it may sign
            // in itself.
            $this->replaced->ignoreRecaller($request);

            if (! $guest) {
                $this->skip($request, $session);
            }
        } elseif ($at !== null && array_diff_key($session->all(), ['_token' => true]) === []) {
            // Sent later by a browser that never got the new ID, and found
            // nothing: a fresh ID, rather than the replaced one back.
            $session->migrate();
        }

        $response = $next($request);

        // Replaced while this request ran, by a sign in that didn't wait for
        // the session lock, or that this request waited for. A guest that
        // signed in itself, pressing the button again after the first
        // answer was lost say, has a new ID of its own that nothing else
        // has, and is saved.
        if ($id !== null && ! $request->attributes->has(static::ATTRIBUTE) && (! $guest || $session->getId() === $id)) {
            $at ??= $this->replaced->replacedAt($id);

            if ($at !== null && $this->replaced->sentBefore($request, $at)) {
                $this->skip($request, $session);
            }
        }

        return $response;
    }

    /**
     * Save the session nowhere. The handler it had is put back once the
     * session is saved, by SkipReplacedSessionCookie: the store outlives
     * the request in a long-running process, such as under Octane.
     */
    protected function skip(Request $request, Store $session): void
    {
        $request->attributes->set(static::ATTRIBUTE, $session->getHandler());
        $session->setHandler(new NullSessionHandler);
    }

    /**
     * A request this can't look after: one with no session (an API route,
     * say), or one whose session started or ends somewhere this can't see,
     * which is said once.
     */
    protected function unwatched(Request $request, mixed $session, Closure $next): Response
    {
        $response = $next($request);

        if ($session !== null || $request->hasSession()) {
            $this->replaced->misplaced($request, class_basename(static::class));
        }

        return $response;
    }
}
