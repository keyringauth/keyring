<?php

declare(strict_types=1);

namespace Keyring\Exceptions;

use Illuminate\Http\Exceptions\ThrottleRequestsException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Keyring\Enums\RefusalReason;

/**
 * Laravel's 429 from a rate limiter on Keyring's routes (TooManyAttempts),
 * whose JSON answer also says why: "reason" is "throttled", as for a sign
 * in the limits refused.
 */
class Throttled extends ThrottleRequestsException
{
    /**
     * Laravel's own JSON for it, with the reason. Any other request is left
     * to Laravel.
     */
    public function render(Request $request): ?JsonResponse
    {
        if (! $request->expectsJson()) {
            return null;
        }

        return new JsonResponse([
            'message' => $this->getMessage(),
            'reason' => RefusalReason::Throttled->value,
        ], $this->getStatusCode(), $this->getHeaders());
    }
}
