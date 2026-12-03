<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Keyring\Factors\EmailCode;
use Keyring\KeyringManager;
use Symfony\Component\HttpFoundation\Response;

/**
 * Answers a sign-in link's routes with a 404 unless the email code factor
 * sends links (EmailCode::withLink()), so the page and its button are only
 * there while the emails carry the link.
 */
class RequireSignInLinks
{
    public function __construct(
        protected KeyringManager $keyring,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $factor = $this->keyring->hasFactor(EmailCode::KEY) ? $this->keyring->factor(EmailCode::KEY) : null;

        abort_unless($factor instanceof EmailCode && $factor->sendsLinks(), 404);

        return $next($request);
    }
}
