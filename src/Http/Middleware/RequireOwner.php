<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Keyring\Login\StepUp;
use Keyring\Support\Duration;
use Symfony\Component\HttpFoundation\Response;

/**
 * Requires the user to have proved what their account counts on within a
 * window, e.g. keyring.owner:15m: for something that only ends what
 * somebody else may have, such as signing out other sessions or removing a
 * new sign-in method. An owner has to be able to, whatever else is on the
 * account by then, so it asks for less than keyring.fresh does: nothing
 * that's new, and any sign in of theirs will do, also through an identity
 * provider that never says when they signed in there.
 * StepUp::unlessOwner() says what's asked. Anything that adds or changes
 * takes keyring.fresh.
 */
class RequireOwner
{
    public function __construct(
        protected StepUp $stepUp,
    ) {}

    public function handle(Request $request, Closure $next, string $window = '15m'): Response
    {
        return $this->stepUp->unlessOwner($request, now()->getTimestamp() - Duration::seconds($window))
            ?? $next($request);
    }
}
