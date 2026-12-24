<?php

declare(strict_types=1);

namespace Keyring\Sso;

use Illuminate\Contracts\Bus\Dispatcher;
use Keyring\Contracts\RevokesTokens;
use Keyring\Facades\Keyring;
use Keyring\Factors\SingleSignOn;
use Keyring\Models\Authenticator;

/**
 * Keeps the refresh token a provider that revokes (RevokesTokens) gave at
 * a sign in on its link, as the link's secret, encrypted with the app's key
 * and never shown, and revokes it when the link goes: unlinked, removed by
 * the app, or deleted with the account. The revocation is queued
 * (RevokeProviderToken) once the transaction the link went in commits, so
 * a link that stays because it rolled back keeps working, and a failure to
 * queue it is reported, so removing a link never waits on, or fails with,
 * the provider.
 */
class TokenRevocations
{
    /**
     * Keep the identity's refresh token on the link, unless its provider
     * can't revoke one. A sign in without one keeps the one it has.
     */
    public function keep(Authenticator $authenticator, Identity $identity): void
    {
        if ($identity->refreshToken !== null && $this->revoker($identity->provider) !== null) {
            $authenticator->secret = $identity->refreshToken;
        }
    }

    /**
     * Revoke the refresh token a link that's gone kept, from the queue.
     */
    public function revoke(Authenticator $authenticator): void
    {
        $token = $authenticator->factor === SingleSignOn::KEY ? rescue(fn () => $authenticator->secret) : null;
        $provider = $authenticator->meta('provider');

        if (! is_string($token) || $token === '' || ! is_string($provider) || $this->revoker($provider) === null) {
            return;
        }

        $job = new RevokeProviderToken($provider, $token, $authenticator->credential_id);

        // Dispatched once committed, or there and then outside a
        // transaction, and not as a pending dispatch is destroyed, so a
        // failure on the sync queue is caught here too.
        $authenticator->getConnection()->afterCommit(fn () => rescue(fn () => app(Dispatcher::class)->dispatch($job)));
    }

    protected function revoker(string $provider): ?RevokesTokens
    {
        $provider = Keyring::sso()->has($provider) ? rescue(fn () => Keyring::sso()->provider($provider), report: false) : null;

        return $provider instanceof RevokesTokens ? $provider : null;
    }
}
