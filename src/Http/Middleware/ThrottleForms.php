<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Routing\Middleware\ThrottleRequests;
use Illuminate\Routing\Router;
use Symfony\Component\HttpFoundation\Response;

/**
 * A named rate limiter on one of Keyring's form routes, e.g.
 * keyring.throttle or keyring.throttle:keyring-session-changes. It's the
 * app's "throttle" middleware (Laravel's ThrottleRequests, or the Redis one
 * an app switched to) with the limiter named, answering as that does.
 *
 * What differs is where it runs. Laravel sorts its throttle middleware
 * ahead of the session middleware, so a limiter keyed on the user would
 * count a request on the guard's word alone: a "remember me" cookie of a
 * session the owner has ended still recalls the user there, and could use
 * up the owner's limit before Keyring's AuthenticateSession signs it out.
 * This class isn't one Laravel sorts, so it runs where the route lists it,
 * after the session is accepted and the route's other checks have passed.
 */
class ThrottleForms
{
    public function __construct(
        protected Container $container,
        protected Router $router,
    ) {}

    public function handle(Request $request, Closure $next, string $limiter = 'keyring'): Response
    {
        $throttle = $this->router->getMiddleware()['throttle'] ?? ThrottleRequests::class;

        return $this->container->make($throttle)->handle($request, $next, $limiter);
    }
}
