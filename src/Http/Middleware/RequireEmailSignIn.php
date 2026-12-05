<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Keyring\Factors\EmailCode;
use Keyring\KeyringManager;
use Symfony\Component\HttpFoundation\Response;

/**
 * Answers the routes of a sign-in with an emailed code with a 404 unless
 * the email code factor signs in (EmailCode::asSignIn()).
 */
class RequireEmailSignIn
{
    public function __construct(
        protected KeyringManager $keyring,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $factor = $this->keyring->hasFactor(EmailCode::KEY) ? $this->keyring->factor(EmailCode::KEY) : null;

        abort_unless($factor instanceof EmailCode && $factor->signsIn(), 404);

        return $next($request);
    }
}
