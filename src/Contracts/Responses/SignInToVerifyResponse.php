<?php

declare(strict_types=1);

namespace Keyring\Contracts\Responses;

use Illuminate\Contracts\Support\Responsable;

/**
 * Sent when an email verification link is opened while signed out, where
 * registration hides who has an account: signing in is what verifies the
 * address, so the user is sent to sign in.
 */
interface SignInToVerifyResponse extends Responsable
{
    //
}
