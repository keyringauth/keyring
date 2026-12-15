<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Routing\Pipeline;
use Illuminate\Routing\Router;

/**
 * Middleware that runs a list from the config, picked for the request.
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
trait RunsListedMiddleware
{
    public function __construct(
        protected Container $container,
        protected Router $router,
    ) {}

    /**
     * @param  array<array-key, mixed>  $middleware  names or classes, as a route takes them
     * @return mixed what the listed middleware or the route answer
     */
    protected function through(Request $request, Closure $next, array $middleware): mixed
    {
        return new Pipeline($this->container)
            ->send($request)
            ->through($this->router->resolveMiddleware($middleware))
            ->then($next);
    }

    /**
     * Call terminate() on each listed middleware that has one, as the
     * kernel does for a route's.
     *
     * @param  array<array-key, mixed>  $middleware
     */
    protected function terminateEach(Request $request, mixed $response, array $middleware): void
    {
        foreach ($this->router->resolveMiddleware($middleware) as $listed) {
            if (! is_string($listed)) {
                continue;
            }

            $instance = $this->container->make(explode(':', $listed, 2)[0]);

            if (is_object($instance) && method_exists($instance, 'terminate')) {
                $instance->terminate($request, $response);
            }
        }
    }
}
