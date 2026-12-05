<?php

declare(strict_types=1);

namespace Keyring\Http\Responses;

use Keyring\Contracts\Responses\FailedResponse as FailedResponseContract;
use Keyring\Enums\RefusalReason;
use Keyring\Exceptions\Refused;
use Keyring\Pipeline\Context;

class FailedResponse implements FailedResponseContract
{
    public function __construct(
        protected Context $context,
    ) {}

    /**
     * The same message whether the account doesn't exist or the proof was
     * wrong, so the response doesn't reveal which accounts exist.
     */
    public function toResponse($request)
    {
        [$reason, $message] = match (true) {
            $this->context->identifying => [RefusalReason::InvalidCredentials, __('auth.failed')],
            $this->context->attempt?->exhausted === true => [RefusalReason::TooManyCodes, __('keyring::keyring.too_many_codes')],
            default => [RefusalReason::InvalidProof, __('keyring::keyring.invalid')],
        };

        throw Refused::because($reason, [$this->context->errorKey() => $message]);
    }
}
