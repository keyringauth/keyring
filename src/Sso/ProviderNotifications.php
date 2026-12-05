<?php

declare(strict_types=1);

namespace Keyring\Sso;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Keyring\Activity\SecurityLog;
use Keyring\Events\ProviderNotified;
use Keyring\Facades\Keyring;
use Keyring\Factors\SingleSignOn;
use Keyring\Models\Authenticator;

/**
 * Acts on what a provider tells the app about its users (ProviderNotification),
 * once each: a provider sends a notification again until it's answered, and
 * a copy of one sent again acts on nothing.
 *
 * A user who stopped using the provider with the app, or deleted their
 * account there, is unlinked, without revoking anything: the provider has
 * already let go. A user whose relay address stopped or started forwarding
 * mail has that kept on the link. Either way ProviderNotified says so, and
 * an unlink is logged as provider_unlinked. A notification for an account
 * nobody linked does nothing.
 */
class ProviderNotifications
{
    /**
     * How long a notification's ID is remembered, longer than providers
     * keep sending one again, and longer than one is taken for (Apple's
     * driver takes them for a day).
     */
    public const int REMEMBER_FOR = 2 * 86400;

    public function __construct(
        protected CacheFactory $cache,
        protected SecurityLog $log,
    ) {}

    /**
     * Act on the notification, unless it was acted on before. False for a
     * copy.
     */
    public function handle(ProviderNotification $notification): bool
    {
        $key = 'keyring:sso:notification:'.hash('sha256', $notification->provider."\0".$notification->id);

        if (! $this->cache->store(config('cache.limiter'))->add($key, true, static::REMEMBER_FOR)) {
            return false;
        }

        $link = Keyring::authenticatorModel()::query()
            ->where('factor', SingleSignOn::KEY)
            ->where('credential_id', SingleSignOn::credentialId($notification->issuer, $notification->subject))
            ->first();

        if (! $link instanceof Authenticator || $link->authenticatable === null) {
            return true;
        }

        $user = $link->user();

        match (true) {
            $notification->unlinks() => $this->unlink($user, $link, $notification),
            $notification->type === ProviderNotification::EMAIL_DISABLED => $link->withMeta('email_forwarding', false)->save(),
            $notification->type === ProviderNotification::EMAIL_ENABLED => $link->withMeta('email_forwarding', true)->save(),
            default => null,
        };

        if ($notification->unlinks() || in_array($notification->type, [ProviderNotification::EMAIL_DISABLED, ProviderNotification::EMAIL_ENABLED], true)) {
            ProviderNotified::dispatch($user, $link, $notification);
        }

        return true;
    }

    /**
     * Delete the link without revoking its token, which the provider has
     * already let go of, and log it.
     */
    protected function unlink(Authenticatable $user, Authenticator $link, ProviderNotification $notification): void
    {
        $link->secret = null;
        $link->delete();

        $this->log->record('provider_unlinked', $user, SingleSignOn::KEY, meta: [
            'name' => $link->name,
            'provider' => $notification->provider,
            'reason' => $notification->type,
        ]);
    }
}
