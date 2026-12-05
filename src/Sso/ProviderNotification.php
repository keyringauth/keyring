<?php

declare(strict_types=1);

namespace Keyring\Sso;

/**
 * What a provider told the app about one of its users, server to server,
 * once it's checked to be the provider's (ReceivesNotifications). The
 * issuer and subject name the account, as an Identity's do.
 *
 * Keyring acts on four types: CONSENT_REVOKED signs the user out and
 * forgets the link's refresh token, ACCOUNT_DELETED signs them out and
 * unlinks them, and EMAIL_DISABLED and EMAIL_ENABLED say whether their
 * private relay address forwards mail. Any other is acknowledged and left
 * alone.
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
     * @param  int|null  $time  when it happened, in seconds since the epoch, or failing that when the provider sent it
     */
    public function __construct(
        public string $provider,
        public string $issuer,
        public string $subject,
        public string $type,
        public string $id,
        public ?string $email = null,
        public array $event = [],
        public ?int $time = null,
    ) {}

    /**
     * Whether the user is gone from the provider for the app: they stopped
     * using it with the app, or deleted their account there. Either way
     * Keyring signs them out.
     */
    public function signsOut(): bool
    {
        return in_array($this->type, [self::CONSENT_REVOKED, self::ACCOUNT_DELETED], true);
    }

    /**
     * Whether the account at the provider is gone for good, and the link
     * with it: they deleted it there.
     */
    public function unlinks(): bool
    {
        return $this->type === self::ACCOUNT_DELETED;
    }

    /**
     * Whether it happened before the moment given, in seconds since the
     * epoch: about a link made since, it's stale. One that doesn't say when
     * it happened isn't.
     */
    public function happenedBefore(int $time): bool
    {
        return $this->time !== null && $this->time < $time;
    }
}
