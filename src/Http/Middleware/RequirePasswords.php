<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Keyring\Factors\Password;
use Keyring\KeyringManager;
use Symfony\Component\HttpFoundation\Response;

/**
 * Answers the routes that save or take away a password with a 404 while
 * the app has no password factor: a password reset or change would save
 * one nobody can sign in with, and a reset would also unlink every
 * identity provider, which may be the user's only way in.
 */
class RequirePasswords
{
    public function __construct(
        protected KeyringManager $keyring,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        abort_unless($this->keyring->hasFactor(Password::KEY), 404);

        return $next($request);
    }
}
