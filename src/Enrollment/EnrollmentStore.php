<?php

declare(strict_types=1);

namespace Keyring\Enrollment;

use Illuminate\Container\Attributes\Scoped;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Database\Eloquent\Model;
use Keyring\Support\EncryptedSession;
use TypeError;

/**
 * Keeps in-progress enrollments with the session, one per factor, and
 * remembers on the server which have been used.
 *
 * Laravel saves the whole session as each request ends, so a slower request
 * that started before an enrollment did saves the session without it, or
 * with an older one. So it's also kept in the rate limiter's store, under
 * the session's ID, and the newest of the two counts. The session's own is
 * for a session given a new ID meanwhile, and for a store that lost it or
 * has an older one (one per process, say, or one that failed for a while).
 */
#[Scoped]
class EnrollmentStore
{
    /** Where they're kept in the session, by factor. */
    public const string KEY = 'keyring.enrollment';

    public function __construct(
        protected EncryptedSession $session,
        protected CacheFactory $cache,
    ) {}

    /**
     * Keep the enrollment for the account that began it. What it remembers
     * (the password typed, a proof that let it past the freeze) was given
     * by that account, and holds for no other.
     *
     * The one it replaces is claimed, so it can't be confirmed when an older
     * copy of the session brings it back: that would save recovery codes
     * other than the ones shown last.
     */
    public function put(Enrollment $enrollment, Authenticatable&Model $user): void
    {
        $replaced = $this->read($this->newest($enrollment->factor));

        if ($replaced !== null) {
            $this->claim($replaced);
        }

        $data = [...$enrollment->toArray(), 'user' => $this->owner($user)];

        $this->session->put($this->key($enrollment->factor), $data);
        $this->store()->put($this->storeKey($enrollment->factor), EncryptedSession::encrypt($data), $this->lasts($enrollment));
    }

    /**
     * The user's enrollment of this factor, if one is in progress. One begun
     * by another account reads as gone, as does one kept before enrollments
     * were kept with their account: an account can stop loading without a
     * sign-out (deleted from another browser, say), and leave its
     * enrollment behind in the session for whoever signs in on it next.
     */
    public function get(string $factor, Authenticatable&Model $user): ?Enrollment
    {
        $data = $this->newest($factor);
        $enrollment = $this->read($data);

        if ($enrollment !== null && ($enrollment->expired || ($data['user'] ?? null) !== $this->owner($user))) {
            $this->forget($factor);

            return null;
        }

        return $enrollment;
    }

    /**
     * The store failing here is only reported: a confirmed enrollment is
     * claimed, so what's left of it adds nothing, and the answer may hold
     * recovery codes shown only once.
     */
    public function forget(string $factor): void
    {
        $this->session->forget($this->key($factor));
        rescue(fn () => $this->store()->forget($this->storeKey($factor)));
    }

    /**
     * Take the enrollment's one confirmation: true the first time, false
     * after. Forgetting it clears the session, but an earlier copy (one the
     * browser holds, with the "cookie" driver, or one a slower request saves
     * again) still has the enrollment, and confirming that again would bring
     * back a set of recovery codes that had since been replaced or used. So
     * it's remembered here, in the rate limiter's store, until the
     * enrollment would have expired.
     */
    public function claim(Enrollment $enrollment): bool
    {
        return $this->store()->add('keyring:enrolled:'.sha1($enrollment->id), true, $this->lasts($enrollment));
    }

    /**
     * What's kept of the factor's enrollment, in the store or the session,
     * whichever has the one begun last.
     *
     * @return array<string, mixed>|null
     */
    protected function newest(string $factor): ?array
    {
        $stored = EncryptedSession::decrypt($this->store()->get($this->storeKey($factor)));
        $held = $this->session->get($this->key($factor));

        return ($held['expires_at'] ?? 0) > ($stored['expires_at'] ?? 0) ? $held : $stored ?? $held;
    }

    /**
     * One kept before enrollments had an ID can't be told from one that was
     * already confirmed, so it reads as gone.
     *
     * @param  array<string, mixed>|null  $data
     */
    protected function read(?array $data): ?Enrollment
    {
        try {
            return isset($data['id']) ? Enrollment::fromArray($data) : null;
        } catch (TypeError) {
            return null;
        }
    }

    protected function store(): Repository
    {
        return $this->cache->store(config('cache.limiter'));
    }

    /**
     * How many seconds the store keeps what's about this enrollment.
     */
    protected function lasts(Enrollment $enrollment): int
    {
        return max(1, $enrollment->expiresAt - now()->getTimestamp()) + 1;
    }

    protected function storeKey(string $factor): string
    {
        return 'keyring:enrollment:'.sha1($this->session->id().'|'.$factor);
    }

    protected function key(string $factor): string
    {
        return static::KEY.'.'.$factor;
    }

    protected function owner(Authenticatable&Model $user): string
    {
        return $user->getMorphClass().':'.$user->getAuthIdentifier();
    }
}
