<?php

declare(strict_types=1);

namespace Keyring\Events;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Queue\SerializesModels;
use Keyring\Models\Authenticator;
use Keyring\Sso\ProviderNotification;

/**
 * An identity provider told the app about a user's link, server to server,
 * and Keyring acted on it: for consent-revoked, the user is signed out and
 * the link's refresh token forgotten, for account-delete, they're signed
 * out and the link is already gone (logged as provider_unlinked), and for
 * email-disabled and email-enabled, the link says whether the relay
 * address forwards mail (meta "email_forwarding"). Listen for the email
 * ones to ask the user for an address that reaches them.
 *
 * Queued, the user goes by their ID as in every other event, and the link,
 * which may be deleted, is kept as it was, without its secret.
 */
class ProviderNotified
{
    use Dispatchable, SerializesModels {
        SerializesModels::__serialize as protected serializeModels;
    }

    public function __construct(
        public readonly Authenticatable $user,
        public readonly Authenticator $authenticator,
        public readonly ProviderNotification $notification,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        return [...$this->serializeModels(), 'authenticator' => $this->authenticator->forQueue()];
    }
}
