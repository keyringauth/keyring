<?php

declare(strict_types=1);

namespace Workbench\App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * The suite's identity provider, as something else for a request whose
 * X-Keyring-Test-Provider header says so: "never" for one that never says
 * when someone signed in there, as Google doesn't, and "gone" for an app
 * that has another provider by now. server.php makes the app anew for each
 * request, so the next one has the usual provider again.
 */
class OtherProvider
{
    public const string HEADER = 'X-Keyring-Test-Provider';

    public function handle(Request $request, Closure $next): Response
    {
        match ($request->headers->get(self::HEADER)) {
            'never' => config(['keyring.sso.providers.contract.freshness' => 'never']),
            'gone' => config(['keyring.sso.providers' => ['another' => config('keyring.sso.providers.contract')]]),
            default => null,
        };

        return $next($request);
    }
}
