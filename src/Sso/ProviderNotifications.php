<?php

declare(strict_types=1);

namespace Keyring\Sso;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Keyring\Activity\SecurityLog;
use Keyring\Enums\SessionEndReason;
use Keyring\Enums\SsoFailure;
use Keyring\Events\ProviderNotified;
use Keyring\Events\SessionsRevoked;
use Keyring\Exceptions\SsoFailed;
use Keyring\Facades\Keyring;
use Keyring\Factors\SingleSignOn;
use Keyring\Models\Authenticator;
use Keyring\Sessions\Sessions;
use Keyring\Sso\Providers\OidcProvider;
use Throwable;

/**
 * Acts on what a provider tells the app about its users (ProviderNotification),
 * once each: a provider sends a notification again until it's answered, and
 * a copy of one sent again acts on nothing. A copy that comes while the
 * first is still being acted on is answered 503, so the provider sends it
 * again, and one whose work fails is forgotten, so that try acts on it.
 *
 * A user who stopped using the provider with the app is signed out of
 * every session, as the provider asks, and the link's refresh token,
 * which no longer works, is forgotten without revoking it. The link stays,
 * so they can sign in with the provider again. A user who deleted their
 * account there is signed out and unlinked, even when the link was their
 * only way in, and logged as provider_unlinked: the account is gone, so
 * they come back through a password reset. Neither touches a link made,
 * or signed in with, after the event happened, which a late copy could
 * otherwise end: then only the sessions that started before the event
 * end. A user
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

    /**
     * How long a notification being acted on holds its ID, so a copy that
     * comes meanwhile is answered 503 and sent again, rather than taken
     * for done when the work may still fail. Longer than the work takes,
     * and short enough that one whose process died partway is acted on
     * when the provider next sends it.
     */
    public const int WORKING_FOR = 300;

    public function __construct(
        protected CacheFactory $cache,
        protected SecurityLog $log,
        protected Sessions $sessions,
    ) {}

    /**
     * Act on the notification, unless it was acted on before. False for a
     * copy.
     *
     * Its ID is held while it's acted on, and only remembered once that
     * succeeds. Both are kept as keys that are there or not, whatever their
     * value, so the Rust crate and the Go module, sharing the cache, read
     * them the same way.
     *
     * @throws SsoFailed (Unavailable) for a copy that came while it's being acted on, which the provider sends again
     * @throws Throwable when the work fails, which the provider's next try does again
     */
    public function handle(ProviderNotification $notification): bool
    {
        $store = $this->cache->store(config('cache.limiter'));
        $id = hash('sha256', $notification->provider."\0".$notification->id);
        [$done, $working] = ['keyring:sso:notification:'.$id, 'keyring:sso:notification-working:'.$id];

        if (! $store->add($working, true, static::WORKING_FOR)) {
            throw SsoFailed::because(SsoFailure::Unavailable, "[{$notification->provider}]'s notification is already being acted on.");
        }

        try {
            if ($store->has($done)) {
                return false;
            }

            $this->act($notification);
            $store->put($done, true, static::REMEMBER_FOR);
        } finally {
            $store->forget($working);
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

        $user = $link->user();

        if ($notification->signsOut() && $this->predates($notification, $link)) {
            $this->signOutEarlier($user, $notification);

            return;
        }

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
     * For a sign-out older than the link's latest sign in: end only the
     * sessions that started before it happened, give or take
     * OidcProvider::LEEWAY, which the provider's sign-out was about. The
     * ones the user has signed in to since, the link and its new refresh
     * token stay.
     */
    protected function signOutEarlier(Authenticatable $user, ProviderNotification $notification): void
    {
        // predates() only says yes to a notification that says when.
        $before = ($notification->time ?? 0) - OidcProvider::LEEWAY;
        $count = $this->sessions->because(SessionEndReason::ProviderSignedOut, fn () => $this->sessions->signOutStartedBefore($user, $before));

        if ($count > 0) {
            SessionsRevoked::dispatch($user, $count);
        }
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
