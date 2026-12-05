<?php

declare(strict_types=1);

namespace Keyring\Login;

use Keyring\Enums\RefusalReason;
use Keyring\Exceptions\Refused;

/**
 * A sign in refused as it completed: the app keeps the account out, or a
 * change meanwhile ended it. Thrown out of the pipeline, so nothing counts
 * it as a wrong proof, and answered there with the FailedResponse a wrong
 * proof gets, so an app's own response can't tell the two apart
 * (Verifier::respond()). Anything else that runs the pipeline gets
 * Keyring's own answer to it.
 *
 * @internal
 */
final class KeptOut extends Refused
{
    public static function as(string $username): self
    {
        return self::because(RefusalReason::InvalidCredentials, [$username => __('auth.failed')]);
    }
}
