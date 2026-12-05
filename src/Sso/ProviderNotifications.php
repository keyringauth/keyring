<?php

declare(strict_types=1);

namespace Keyring\Sso;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Keyring\Activity\SecurityLog;
use Keyring\Enums\SessionEndReason;
use Keyring\Events\ProviderNotified;
use Keyring\Events\SessionsRevoked;
use Keyring\Facades\Keyring;
use Keyring\Factors\SingleSignOn;
use Keyring\Models\Authenticator;
use Keyring\Sessions\Sessions;
use Keyring\Sso\Providers\OidcProvider;
use Throwable;

/**
 * Acts on what a provider tells the app about its users (ProviderNotification),
 * once each: a provider sends a notification again until it's answered, and
 * a copy of one sent again acts on nothing. One whose work fails is
 * forgotten, so the provider's next try acts on it.
 *
 * A user who stopped using the provider with the app is signed out of
 * every session, as the provider asks, and the link's refresh token,
 * which no longer works, is forgotten without revoking it. The link stays,
 * so they can sign in with the provider again. A user who deleted their
 * account there is signed out and unlinked, even when the link was their
 * only way in, and logged as provider_unlinked: the account is gone, so
 * they come back through a password reset. Neither touches a link made,
 * or signed in with, after the event happened, which a late copy could
 * otherwise end. A user
 * whose relay address stopped or started forwarding mail has that kept on
 * the link. Each dispatches ProviderNotified. A notification for an
 * account nobody linked does nothing.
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
        protected Sessions $sessions,
    ) {}

    /**
     * Act on the notification, unless it was acted on before. False for a
     * copy.
     *
     * @throws Throwable when the work fails, which the provider's next try does again
     */
    public function handle(ProviderNotification $notification): bool
    {
        $store = $this->cache->store(config('cache.limiter'));
        $key = 'keyring:sso:notification:'.hash('sha256', $notification->provider."\0".$notification->id);

        if (! $store->add($key, true, static::REMEMBER_FOR)) {
            return false;
        }

        try {
            $this->act($notification);
        } catch (Throwable $e) {
            $store->forget($key);

            throw $e;
        }

        return true;
    }

    /**
     * Its changes to the link and the event together, so a listener that
     * throws leaves the link as it was for the next try. The sessions it
     * ends stay ended, which the next try does again anyway.
     */
    protected function act(ProviderNotification $notification): void
    {
        $about = $notification->signsOut() || in_array($notification->type, [ProviderNotification::EMAIL_DISABLED, ProviderNotification::EMAIL_ENABLED], true);

        if (! $about) {
            return;
        }

        $link = Keyring::authenticatorModel()::query()
            ->where('factor', SingleSignOn::KEY)
            ->where('credential_id', SingleSignOn::credentialId($notification->issuer, $notification->subject))
            ->first();

        if (! $link instanceof Authenticator || $link->authenticatable === null) {
            return;
        }

        if ($notification->signsOut() && $this->predates($notification, $link)) {
            return;
        }

        $user = $link->user();

        $link->getConnection()->transaction(function () use ($user, $link, $notification) {
            match (true) {
                $notification->unlinks() => $this->unlink($user, $link, $notification),
                $notification->signsOut() => $this->forgetToken($link),
                $notification->type === ProviderNotification::EMAIL_DISABLED => $link->withMeta('email_forwarding', false)->save(),
                default => $link->withMeta('email_forwarding', true)->save(),
            };

            if ($notification->signsOut()) {
                SessionsRevoked::dispatch($user, $this->sessions->because(SessionEndReason::ProviderSignedOut, fn () => $this->sessions->signOutEverywhere($user)));
            }

            ProviderNotified::dispatch($user, $link, $notification);
        });
    }

    /**
     * Whether the sign-out happened before the link was last made or signed
     * in with: a late copy of one about an earlier grant, which would sign
     * the user out of the new one and forget its refresh token. A sign in
     * with the provider stamps last_used_at, so a user who stopped using it
     * and then signed in with it again keeps the new sign in.
     *
     * The provider's clock and the app's can disagree, so the event has to
     * be more than OidcProvider::LEEWAY older than that to be left alone.
     * Erring that way means a copy that's only just late still signs the
     * user out, which they can undo by signing in again, while one made
     * seconds after a sign in, by a clock running behind, is never dropped.
     */
    protected function predates(ProviderNotification $notification, Authenticator $link): bool
    {
        $latest = max($link->created_at?->getTimestamp() ?? 0, $link->last_used_at?->getTimestamp() ?? 0);

        return $latest > 0 && $notification->happenedBefore($latest - OidcProvider::LEEWAY);
    }

    /**
     * Forget the link's refresh token without revoking it: the provider
     * already let it go.
     */
    protected function forgetToken(Authenticator $link): void
    {
        $link->secret = null;
        $link->save();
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
