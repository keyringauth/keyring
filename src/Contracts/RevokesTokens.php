<?php

declare(strict_types=1);

namespace Keyring\Contracts;

use Keyring\Exceptions\SsoFailed;

/**
 * An identity provider that can be told to forget an app's authorization
 * for a user, such as Apple, which asks apps to revoke it when a user
 * deletes their account. Keyring keeps the refresh token the provider gave
 * at each sign in on the link, encrypted, and revokes it whenever the link
 * goes, from the queue (RevokeProviderToken), so a provider that's down
 * never holds up the user.
 */
interface RevokesTokens extends IdentityProvider
{
    /**
     * Revoke the refresh token, and with it what the user authorized.
     *
     * @throws SsoFailed when the provider can't be reached or refuses
     */
    public function revoke(#[\SensitiveParameter] string $refreshToken): void;
}
