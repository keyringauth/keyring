<?php

declare(strict_types=1);

namespace Keyring\Exceptions;

use LogicException;

/**
 * A setup that can't work without signing in by email.
 */
class EmailSignInRequired extends LogicException
{
    /**
     * Registration in an app with no password factor creates accounts with
     * no password, which sign in with a code sent to their address. Without
     * EmailCode::asSignIn() they'd have no way in at all.
     */
    public static function forRegistration(): self
    {
        return new self('Registration is on and the app has no password factor, so new accounts have no password and sign in with a code emailed to them. Register EmailCode::asSignIn() in Keyring::factors(), or add the Password factor back.');
    }
}
