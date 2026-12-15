<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Keyring\Sessions\BearerTokens;

/**
 * What starting an impersonation asks of the impersonator's session, on
 * Keyring's keyring.impersonation.store route: the middleware listed in
 * impersonation.middleware. A bearer request skips them, as starting
 * refuses it whatever the session proved (ImpersonationRefusal::Bearer):
 * the client is told so, rather than asked to confirm first and refused
 * after.
 *
 * @internal
 */
class StepUpToImpersonate
{
    use RunsListedMiddleware;

    /**
     * @return mixed what the listed middleware or the route answer
     */
    public function handle(Request $request, Closure $next)
    {
        return BearerTokens::carries($request) ? $next($request) : $this->through($request, $next, $this->middleware());
    }

    public function terminate(Request $request, mixed $response): void
    {
        $this->terminateEach($request, $response, $this->middleware());
    }

    /**
     * @return array<array-key, mixed>
     */
    protected function middleware(): array
    {
        return (array) config('keyring.impersonation.middleware');
    }
}
