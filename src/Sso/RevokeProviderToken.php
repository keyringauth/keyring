<?php

declare(strict_types=1);

namespace Keyring\Sso;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Keyring\Contracts\RevokesTokens;
use Keyring\Facades\Keyring;
use Keyring\Factors\SingleSignOn;
use Throwable;

/**
 * Revoke a refresh token at the provider that gave it, for a link that's
 * gone. Queued and encrypted, so the token is never in the queue in the
 * clear, and retried a few times, further apart each time, while the
 * provider can't be reached or refuses. A provider no longer configured,
 * or that no longer revokes, has nothing to retry.
 *
 * Revoking a refresh token ends everything the user authorized the app to
 * have (Apple's revocation does), so a token whose account the user has
 * linked again since isn't revoked: that would end the new link's grant
 * too, and a retry can come hours after the link went.
 */
class RevokeProviderToken implements ShouldBeEncrypted, ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable;

    public int $tries = 5;

    public function __construct(
        public readonly string $provider,
        #[\SensitiveParameter] public readonly string $refreshToken,
        public readonly ?string $credentialId = null,
    ) {}

    /**
     * Seconds to wait before each retry.
     *
     * @return list<int>
     */
    public function backoff(): array
    {
        return [60, 300, 1800, 7200];
    }

    public function handle(): void
    {
        if ($this->linkedAgain()) {
            return;
        }

        $provider = rescue(fn () => Keyring::sso()->provider($this->provider), report: false);

        if ($provider instanceof RevokesTokens) {
            $provider->revoke($this->refreshToken);
        }
    }

    /**
     * Whether the account the token was for is linked again: the link it
     * came from is gone, so any link to it is newer.
     */
    protected function linkedAgain(): bool
    {
        return $this->credentialId !== null && Keyring::authenticatorModel()::query()
            ->useWritePdo()
            ->where('factor', SingleSignOn::KEY)
            ->where('credential_id', $this->credentialId)
            ->exists();
    }

    /**
     * Out of tries: reported without the token, which the failed job's
     * payload keeps encrypted.
     */
    public function failed(Throwable $e): void
    {
        report($e);
    }
}
