<?php

declare(strict_types=1);

namespace Workbench\App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use Symfony\Component\HttpFoundation\Response;

/**
 * Runs the request at the time its X-Keyring-Test-Clock header says, in
 * seconds after now. Each simulated browser keeps its own clock, so a test
 * can make its session's verification go stale without moving time for
 * any other test. It runs before everything else, the session included.
 */
class MoveClock
{
    public const string HEADER = 'X-Keyring-Test-Clock';

    public function handle(Request $request, Closure $next): Response
    {
        $offset = $request->headers->get(self::HEADER);

        // Set on every request, and left set for whatever runs once the
        // response is sent. A server worker serves many requests, and the
        // clock would otherwise carry over to the next one.
        Date::setTestNow();

        if ($offset !== null && preg_match('/^\d{1,9}$/', $offset) === 1) {
            Date::setTestNow(Date::now()->addSeconds((int) $offset));
        }

        return $next($request);
    }
}
