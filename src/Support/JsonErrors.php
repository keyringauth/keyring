<?php

declare(strict_types=1);

namespace Keyring\Support;

use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Foundation\Exceptions\Handler;
use Illuminate\Http\Request;
use Throwable;

/**
 * Whether Laravel's exception handler would answer an exception with JSON,
 * for an exception of Keyring's that renders itself: by the app's
 * shouldRenderJsonWhen() when it gave one, as the handler goes by, or by
 * whether the request expects JSON.
 */
final class JsonErrors
{
    public static function wanted(Request $request, Throwable $e): bool
    {
        /** @var ExceptionHandler $handler */
        $handler = app()->make(ExceptionHandler::class);

        if (! $handler instanceof Handler) {
            return $request->expectsJson(); // @codeCoverageIgnore
        }

        // The handler keeps its decision to itself, so it's asked from inside.
        return (fn (): bool => $this->shouldReturnJson($request, $e))->call($handler);
    }
}
