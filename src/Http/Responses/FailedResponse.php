<?php

declare(strict_types=1);

namespace Keyring\Http\Responses;

use Keyring\Contracts\Responses\FailedResponse as FailedResponseContract;
use Keyring\Enums\RefusalReason;
use Keyring\Exceptions\Refused;
use Keyring\Facades\Keyring;
use Keyring\Login\KeptOut;
use Keyring\Pipeline\Context;

class FailedResponse implements FailedResponseContract
{
    public function __construct(
        protected Context $context,
    ) {}

    /**
     * The same message whether the account doesn't exist or the proof was
     * wrong, so the response doesn't reveal which accounts exist. A right
     * proof for an account kept out is answered as an unknown account.
     */
    public function toResponse($request)
    {
        throw match (true) {
            $this->context->keptOut => KeptOut::as(Keyring::username()),
            $this->context->identifying => Refused::because(RefusalReason::InvalidCredentials, [$this->context->errorKey() => __('auth.failed')]),
            $this->context->attempt?->exhausted === true => Refused::because(RefusalReason::TooManyCodes, [$this->context->errorKey() => __('keyring::keyring.too_many_codes')]),
            default => Refused::because(RefusalReason::InvalidProof, [$this->context->errorKey() => __('keyring::keyring.invalid')]),
        };
    }
}
