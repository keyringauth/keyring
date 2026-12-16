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
     * same, with keyring.owner in place of keyring.fresh, for as long, also
     * where that's in a middleware group. Asked for with each request, as an
     * app's groups may not be there yet when its routes are cached.
     *
     * @return array<array-key, mixed>
     */
    public static function toTakeAway(): array
    {
        return self::swap(app('router')->resolveMiddleware(self::toChange()), RequireFreshVerification::class, RequireOwner::class);
    }

    /**
     * The same list with one of Keyring's in place of another, with what it
     * was given.
     *
     * @param  array<array-key, mixed>  $resolved  by class, as the router resolves them
     * @param  class-string  $from
     * @param  class-string  $to
     * @return array<array-key, mixed>
     */
    public static function swap(array $resolved, string $from, string $to): array
    {
        return array_map(fn (mixed $middleware) => is_string($middleware) && ($middleware === $from || str_starts_with($middleware, $from.':'))
            ? $to.substr($middleware, strlen($from))
            : $middleware, $resolved);
    }
}
