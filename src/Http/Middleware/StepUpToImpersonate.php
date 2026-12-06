<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Routing\Pipeline;
use Illuminate\Routing\Router;
use Keyring\Sessions\BearerTokens;

/**
 * What starting an impersonation asks of the impersonator's session, on
 * Keyring's keyring.impersonation.store route: the middleware listed in
 * impersonation.middleware. A bearer request skips them, as starting
 * refuses it whatever the session proved (ImpersonationRefusal::Bearer):
 * the client is told so, rather than asked to confirm first and refused
 * after.
 *
 * Run here rather than listed on the route, they differ in three ways:
 *
 * - Laravel sorts them by priority among themselves, not with the rest of
 *   the route's middleware.
 * - They aren't de-duplicated against the route's own: listing
 *   keyring.throttle there counts each request twice.
 * - The config is read on each request, not when the routes load.
 *
 * Each still gets its terminate(), as the kernel calls it.
 *
 * @internal
 */
class StepUpToImpersonate
{
    public function __construct(
        protected Container $container,
        protected Router $router,
    ) {}

    /**
     * @return mixed what the listed middleware or the route answer
     */
    public function handle(Request $request, Closure $next)
    {
        if (BearerTokens::carries($request)) {
            return $next($request);
        }

        return new Pipeline($this->container)
            ->send($request)
            ->through($this->middleware())
            ->then($next);
    }

    /**
     * Call terminate() on each listed middleware that has one, as the
     * kernel does for a route's.
     */
    public function terminate(Request $request, mixed $response): void
    {
        foreach ($this->middleware() as $middleware) {
            if (! is_string($middleware)) {
                continue;
            }

            $instance = $this->container->make(explode(':', $middleware, 2)[0]);

            if (is_object($instance) && method_exists($instance, 'terminate')) {
                $instance->terminate($request, $response);
            }
        }
    }

    /**
     * @return array<int, string|Closure>
     */
    protected function middleware(): array
    {
        return $this->router->resolveMiddleware((array) config('keyring.impersonation.middleware'));
    }
}
