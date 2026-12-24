<?php

declare(strict_types=1);

namespace Keyring\Contracts;

use Keyring\Exceptions\SsoFailed;
use Keyring\Sso\ProviderNotification;

/**
 * An identity provider that tells the app, server to server, when a user
 * stops using it with the app or changes what it shares, such as Apple's
 * notifications. Keyring takes them at POST /auth/{provider}/notifications
 * (keyring.sso.notifications): it unlinks the user when they're gone, and
 * keeps on the link whether their relay address forwards mail.
 */
interface ReceivesNotifications extends IdentityProvider
{
    /**
     * The notification a request's body holds, once it's checked to come
     * from the provider, for this app, and recently.
     *
     * @param  array<array-key, mixed>  $body  the request's body, as parsed
     *
     * @throws SsoFailed when it isn't one the provider sent
     */
    public function notification(array $body): ProviderNotification;
}
