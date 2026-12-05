<?php

declare(strict_types=1);

namespace Keyring\Enums;

/**
 * Why Keyring refused a sign in, a step, a code or an enrollment: the
 * "reason" beside "message" and "errors" in its 422 and 429 JSON answers,
 * so a frontend can tell them apart without reading the wording, which is
 * translated. Field validation, last_factor, a frozen change and its
 * proof, a failed single sign-on callback and a bad reset token carry none.
 */
enum RefusalReason: string
{
    /** The username and password, or the first factor, matched no account. */
    case InvalidCredentials = 'invalid_credentials';
    /** The answer to a step, a confirm or an enrollment was wrong, or the password to add or remove a sign-in method, or the current password to change it. */
    case InvalidProof = 'invalid_proof';
    /** Too many wrong codes for one sign in or enrollment. */
    case TooManyCodes = 'too_many_codes';
    /** The sign in, step-up or enrollment ran out of time: start again. */
    case Expired = 'expired';
    /** A rate limit refused it, for a while: the message says how long. */
    case Throttled = 'throttled';
    /** Too many failures in a row: a password reset lets the user in again. */
    case AccountLocked = 'account_locked';
    /** Too many failures in a row on one sign-in method, which has to be set up again. */
    case FactorLocked = 'factor_locked';
    /** The account needs a sign-in method the app doesn't have. */
    case Unavailable = 'unavailable';
}
