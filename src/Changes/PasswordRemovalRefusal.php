<?php

declare(strict_types=1);

namespace Keyring\Changes;

use Illuminate\Validation\ValidationException;
use RuntimeException;

/**
 * Carries a refused password removal out of the user's lock, so the
 * refusal is recorded once the lock's transaction is over.
 *
 * @internal
 */
final class PasswordRemovalRefusal extends RuntimeException
{
    /**
     * @param  'last_factor'|'frozen'  $reason
     */
    public function __construct(
        public readonly ValidationException $refusal,
        public readonly string $reason,
    ) {
        parent::__construct($refusal->getMessage());
    }
}
