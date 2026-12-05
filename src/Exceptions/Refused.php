<?php

declare(strict_types=1);

namespace Keyring\Exceptions;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;
use Keyring\Enums\RefusalReason;
use Keyring\Support\JsonErrors;

/**
 * A refusal with its errors on fields, as any ValidationException, and why,
 * which a JSON answer carries as "reason" beside "message" and "errors". A
 * page visit gets the errors back as any form's. Made with because(): one
 * made any other way has no reason, and is answered as any
 * ValidationException is.
 */
class Refused extends ValidationException
{
    public ?RefusalReason $reason = null;

    /**
     * @param  array<string, string|list<string>>  $messages
     */
    public static function because(RefusalReason $reason, array $messages, int $status = 422): static
    {
        $refused = static::withMessages($messages)->status($status);
        $refused->reason = $reason;

        return $refused;
    }

    /**
     * Laravel's own JSON for a ValidationException, with the reason, where
     * Laravel would answer with JSON. Any other request is left to Laravel,
     * so it goes back to the form.
     */
    public function render(Request $request): ?JsonResponse
    {
        if ($this->reason === null || ! JsonErrors::wanted($request, $this)) {
            return null;
        }

        return new JsonResponse([
            'message' => $this->getMessage(),
            'errors' => $this->errors(),
            'reason' => $this->reason->value,
        ], $this->status);
    }
}
