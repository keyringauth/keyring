<?php

declare(strict_types=1);

namespace Keyring\Sessions;

use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Str;
use Keyring\Features;
use Keyring\Support\KeyedHash;
use LogicException;
use Symfony\Component\HttpFoundation\Response;

/**
 * Bearer session tokens (Features::bearerTokens()): the session cookie,
 * carried in a header by a client that can't keep Laravel's cookies, such
 * as a frontend on another site or a mobile app.
 *
 * A token is the session's ID, encrypted with the app's key and signed
 * with a keyed hash of its own (KeyedHash::BEARER_TOKENS), so it names
 * the same session a cookie would, and everything Keyring does with
 * sessions works on it as it is: the registry record, rotating the ID,
 * signing out, the replaced IDs and the session lock. The server keeps
 * nothing new, and a database's session IDs make no token without the key.
 *
 * Keyring's StartSession reads the token from the Authorization header
 * alone, never the query string, the body or a cookie, and stands it in
 * for the session cookie. The answer carries no session cookies, and a new
 * token whenever the session it leaves has a new ID: the first request, a
 * sign in, a rotation, a sign-out.
 *
 * An Authorization header that holds no token of the app's, such as a
 * Sanctum token or a gateway's JWT, leaves the request alone: its cookies,
 * the CSRF check and its answer are a cookie request's, unless it also asks
 * for a token with "Keyring-Session: bearer".
 */
class BearerTokens
{
    /**
     * The request header a client without a token yet sends, as
     * "Keyring-Session: bearer", to be given one.
     */
    public const string ASK = 'Keyring-Session';

    /**
     * The response header a new token comes back in.
     */
    public const string HEADER = 'Keyring-Session-Token';

    /**
     * The request attribute that says the request came with a token, or
     * asked for one.
     */
    public const string ATTRIBUTE = 'keyring.bearer';

    /**
     * The request attribute that holds the session ID the token named, if
     * the session started with it.
     */
    public const string SENT = 'keyring.bearer.sent';

    /**
     * What Keyring logs when the app starts sessions with a StartSession
     * that doesn't read the token.
     */
    public const string UNSTARTED = "Keyring's bearer session tokens are on, but the app starts sessions with a StartSession that doesn't read them, so a request that sends or asks for a token gets a cookie session and no token. Bind a subclass of Keyring\\Http\\Middleware\\StartSession, or use Keyring\\Concerns\\SkipsReplacedSessions in yours. See \"Bearer Tokens\" in Keyring's headless frontends docs.";

    /**
     * Whether the request came with one of the app's tokens or asked for
     * one, with the feature on. Another Authorization header, one the app
     * didn't give out, isn't a bearer request's on its own.
     */
    public function wanted(Request $request): bool
    {
        return Features::enabled(Features::bearerTokens())
            && (strtolower((string) $request->headers->get(self::ASK)) === 'bearer' || $this->named($request) !== null);
    }

    /**
     * Whether Keyring's StartSession treated the request as a bearer one.
     */
    public static function carries(Request $request): bool
    {
        return $request->attributes->get(self::ATTRIBUTE) === true;
    }

    /**
     * Put the session the token names where Laravel looks for the session
     * cookie, and take away the request's own cookies that would put it in
     * another session: the session's, its XSRF token and "remember me",
     * every session guard's, not only Keyring's (cookies()). The
     * device cookie stays, so a client that keeps cookies keeps device
     * trust. A request that asked for a token and sent one that isn't the
     * app's has no session ID left, and Laravel starts a new session, as
     * for a browser with no cookie.
     */
    public function open(Request $request, Session $session): void
    {
        if (config('session.driver') === 'cookie') {
            throw new LogicException("Keyring's bearer session tokens need a session driver that keeps sessions on the server: the cookie driver keeps them in the cookie a bearer client doesn't send. Set SESSION_DRIVER to database, redis or another server-side store.");
        }

        $request->attributes->set(self::ATTRIBUTE, true);

        foreach ($this->cookies($session) as $name) {
            $request->cookies->remove($name);
            $request->cookies->remove(Str::after(Str::after($name, '__Host-'), '__Secure-'));
        }

        $id = $this->named($request);

        if ($id !== null) {
            $request->cookies->set($session->getName(), $id);
        }
    }

    /**
     * The cookies a bearer request ignores and its answer never sets: those
     * of a replaced session (ReplacedSessions::cookies()), and the "remember
     * me" cookie of every session guard, so another guard's can't sign a
     * bearer request in either.
     *
     * @return list<string>
     */
    public function cookies(Session $session): array
    {
        $replaced = app(ReplacedSessions::class);

        return array_values(array_unique([...$replaced->cookies($session), ...$replaced->recallers()]));
    }

    /**
     * Take the session's cookies off the answer, and give the client a new
     * token when the session has a new ID, unless the session wasn't saved
     * (ReplacedSessions): its ID is one no request will find.
     */
    public function close(Request $request, Response $response, Session $session, bool $saved): void
    {
        $sent = $request->attributes->get(self::SENT);

        if ($saved && $session->getId() !== $sent) {
            $response->headers->set(self::HEADER, $this->issue($session->getId()));
            $response->headers->set('Cache-Control', 'no-store, private');
        }
    }

    /**
     * The token for a session ID.
     */
    public function issue(#[\SensitiveParameter] string $id): string
    {
        return Crypt::encryptString(KeyedHash::make(KeyedHash::BEARER_TOKENS, $id).'|'.$id);
    }

    /**
     * The session ID a token names, or null for one that isn't the app's.
     */
    public function sessionId(#[\SensitiveParameter] string $token): ?string
    {
        try {
            $plain = Crypt::decryptString($token);
        } catch (DecryptException) {
            return null;
        }

        // Signed with a key of its own, so a value the app encrypts for
        // anyone who asks, such as one put in a form, is never a token.
        [$mac, $id] = array_pad(explode('|', $plain, 2), 2, '');

        return strlen($id) === 40 && ctype_alnum($id) && $this->signedFor($mac, $id) ? $id : null;
    }

    protected function signedFor(string $mac, #[\SensitiveParameter] string $id): bool
    {
        return array_any(KeyedHash::candidates(KeyedHash::BEARER_TOKENS, $id), fn (string $candidate) => hash_equals($candidate, $mac));
    }

    /**
     * The session ID the request's token names, or null for a request with
     * no token of the app's.
     */
    protected function named(Request $request): ?string
    {
        $token = $this->token($request);

        return $token === null ? null : $this->sessionId($token);
    }

    /**
     * The token in the Authorization header, the only place one is read
     * from.
     */
    protected function token(Request $request): ?string
    {
        $header = (string) $request->headers->get('Authorization');

        return preg_match('/^Bearer +(\S+)\s*$/i', $header, $matches) === 1 ? $matches[1] : null;
    }
}
