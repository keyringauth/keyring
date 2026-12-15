<?php

declare(strict_types=1);

namespace Keyring\Enums;

/**
 * What a confirm that it's the owner is for, which decides what of the
 * account can answer it (Login\Confirming). One for an assurance level
 * has none: any of the account's sign-in methods raises that.
 *
 * @internal
 */
enum Confirms: string
{
    // To add or change something (keyring.fresh).
    case Change = 'change';

    // To take away something new, or to end other sessions (keyring.owner).
    case TakeAway = 'take-away';

    // The confirm page, visited without being sent there, as Laravel's
    // password.confirm does.
    case Visit = 'visit';
}
