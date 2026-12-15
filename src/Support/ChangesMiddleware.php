<?php

declare(strict_types=1);

namespace Keyring\Support;

use Illuminate\Support\Arr;
use Keyring\Http\Middleware\RequireFreshVerification;
use Keyring\Http\Middleware\RequireOwner;

/**
 * The middleware for the routes that change how someone signs in, as
 * keyring.changes_middleware lists it.
 *
 * @internal
 */
final class ChangesMiddleware
{
    /**
     * To add or change something.
     *
     * @return array<array-key, mixed>
     */
    public static function toChange(): array
    {
        return Arr::wrap(config('keyring.changes_middleware'));
    }

    /**
     * To take away something new, or to end other sessions and devices: the
     * same, with keyring.owner in place of keyring.fresh, for as long.
     *
     * @return array<array-key, mixed>
     */
    public static function toTakeAway(): array
    {
        return array_map(fn (mixed $middleware) => is_string($middleware)
            ? preg_replace(['/^keyring\.fresh(?=:|$)/', '/^'.preg_quote(RequireFreshVerification::class, '/').'(?=:|$)/'], ['keyring.owner', addcslashes(RequireOwner::class, '\\')], $middleware)
            : $middleware, self::toChange());
    }
}
