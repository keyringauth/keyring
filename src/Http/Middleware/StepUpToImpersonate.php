<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Routing\Pipeline;
use Illuminate\Routing\Router;
use Keyring\Sessions\BearerTokens;
use Symfony\Component\HttpFoundation\Response;

/**
 * What starting an impersonation asks of the impersonator's session, on
 * Keyring's keyring.impersonation.store route: the middleware listed in
 * impersonation.middleware, run here as the route would run them. A
 * bearer request skips them, as starting refuses it whatever the session
 * proved (ImpersonationRefusal::Bearer): the client is told so, rather
 * than asked to confirm first and refused after.
 *
 * @internal
 */
class StepUpToImpersonate
{
    public function __construct(
        protected Container $container,
        protected Router $router,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (BearerTokens::carries($request)) {
            return $next($request);
        }

        return new Pipeline($this->container)
            ->send($request)
            ->through($this->router->resolveMiddleware((array) config('keyring.impersonation.middleware')))
            ->then($next);
    }
}
