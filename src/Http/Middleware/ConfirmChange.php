<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Keyring\Facades\Keyring;
use Keyring\Models\Authenticator;
use Keyring\Support\ChangesMiddleware;
use Keyring\UserKeyring;

/**
 * The changes_middleware for a route where what it takes depends on what
 * it's about: something the account counts on takes what any change does,
 * and something new only what ending a session does. The owner may not be
 * who added it, and then can't show that they have it. Ending something
 * always takes the latter.
 *
 * @internal
 */
class ConfirmChange
{
    use RunsListedMiddleware;

    /**
     * @param  'authenticator'|'password'|'ending'  $what  the one the route names, the password, or something that's only ended
     */
    public function handle(Request $request, Closure $next, string $what): mixed
    {
        if ($what === 'ending') {
            return $this->through($request, $next, ChangesMiddleware::toTakeAway());
        }

        $keyring = Keyring::for(Keyring::user());

        // The password routes aren't there for someone the app doesn't let
        // have one, whatever they'd confirm with.
        abort_if($what === 'password' && ! Keyring::allowsPassword($keyring->user), 404);

        $isNew = $what === 'password'
            ? Keyring::hasPassword($keyring->user) && ! $keyring->takesCurrentPassword()
            : $this->isNew($keyring, $request->route('authenticator'));

        return $this->through($request, $next, $isNew ? ChangesMiddleware::toTakeAway() : ChangesMiddleware::toChange());
    }

    public function terminate(Request $request, mixed $response): void
    {
        $this->terminateEach($request, $response, ChangesMiddleware::toChange());
    }

    /**
     * One that isn't the user's, or isn't confirmed, is the controller's
     * to answer, after what any change takes.
     */
    protected function isNew(UserKeyring $keyring, mixed $id): bool
    {
        $authenticator = $keyring->find(is_string($id) ? $id : null);

        return $authenticator instanceof Authenticator && ! $keyring->counts($authenticator);
    }
}
