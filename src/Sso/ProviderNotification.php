<?php

declare(strict_types=1);

namespace Keyring\Sso;

/**
 * What a provider told the app about one of its users, server to server,
 * once it's checked to be the provider's (ReceivesNotifications). The
 * issuer and subject name the account, as an Identity's do.
 *
 * Keyring acts on four types: CONSENT_REVOKED and ACCOUNT_DELETED unlink
 * the user, and EMAIL_DISABLED and EMAIL_ENABLED say whether their private
 * relay address forwards mail. Any other is acknowledged and left alone.
 */
final readonly class ProviderNotification
{
    public const string CONSENT_REVOKED = 'consent-revoked';

    public const string ACCOUNT_DELETED = 'account-delete';

    public const string EMAIL_DISABLED = 'email-disabled';

    public const string EMAIL_ENABLED = 'email-enabled';

    /**
     * @param  string  $id  the notification's own ID, the same each time the provider sends it again
     * @param  array<string, mixed>  $event  everything the provider said, as it said it
     */
    public function __construct(
        public string $provider,
        public string $issuer,
        public string $subject,
        public string $type,
        public string $id,
        public ?string $email = null,
        public array $event = [],
    ) {}

    /**
     * Whether the user is gone: they stopped using the provider with the
     * app, or deleted their account there.
     */
    public function unlinks(): bool
    {
        return in_array($this->type, [self::CONSENT_REVOKED, self::ACCOUNT_DELETED], true);
    }
}
