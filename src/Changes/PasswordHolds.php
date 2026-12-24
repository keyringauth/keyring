<?php

declare(strict_types=1);

namespace Keyring\Changes;

use Illuminate\Container\Attributes\Scoped;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Session\Session;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Keyring\Events\PasswordChangeRequired;
use Keyring\Facades\Keyring;
use Keyring\Models\PasswordHold;

/**
 * Users held until they choose a new password. NIST SP 800-63B-4 (Sec.
 * 3.1.1.2) never has passwords changed on a schedule, and always has one
 * changed when there's evidence it was compromised.
 *
 * A hold is a row, not something in the session or the cache, so signing
 * out and in again doesn't shake it off and clearing the cache doesn't lift
 * it. Only a new password does, however it's set: a change, or a reset.
 * Not the password it was placed over, chosen again after another.
 */
#[Scoped]
class PasswordHolds
{
    /** Who a session last found without a hold, and when, to look again later. */
    public const string CLEAR = 'keyring.password_hold_clear';

    /** Seconds a session goes on trusting that there was no hold. */
    protected const int RECHECK = 60;

    public function __construct(
        protected Session $session,
    ) {}

    /**
     * Hold the user until their password changes. Returns whether they're
     * held: an account with no password has nothing to change, and a hold
     * on one would only lock it out.
     *
     * The hold keeps the hash of the password it was placed over, so a
     * change back to that password isn't taken for a new one, even once a
     * change to another has lifted it (see PasswordHold::KEEP_LIFTED_FOR).
     */
    public function place(Authenticatable&Model $user, ?string $reason = null): bool
    {
        if (! Keyring::hasPassword($user)) {
            return false;
        }

        $password = $user->getAuthPassword();

        // This request's session may just have been told there was none.
        $this->session->forget(static::CLEAR);

        // One hold is enough, however often the evidence turns up, and two
        // requests finding it at once make one between them.
        $placed = PasswordHold::migrated(function () use ($user, $reason, $password) {
            $hold = PasswordHold::query()->firstOrCreate(
                ['authenticatable_type' => $user->getMorphClass(), 'authenticatable_id' => $user->getKey()],
                ['reason' => $reason, 'password' => $password],
            );

            // A lifted one is put back in force over the password the
            // account has now, once, however many requests find it at once.
            return $hold->wasRecentlyCreated || PasswordHold::query()
                ->whereKey($hold->getKey())
                ->whereNotNull('lifted_at')
                ->update(['reason' => $reason, 'password' => $password, 'lifted_at' => null, 'created_at' => now(), 'updated_at' => now()]) > 0;
        });

        if ($placed) {
            PasswordChangeRequired::dispatch($user, $reason);
        }

        return true;
    }

    public function holds(Authenticatable&Model $user): bool
    {
        return Keyring::hasPassword($user) && PasswordHold::migrated(fn () => $this->query($user)->exists());
    }

    /**
     * Whether the signed-in user is held, asked on every request. The
     * answer "no" is kept in the session for a minute, so a signed-in page
     * view isn't a query each time. A hold placed from elsewhere reaches a
     * session within that minute; "yes" is asked again every time, so the
     * session is let go the moment the password changes.
     */
    public function holdsSession(Authenticatable&Model $user): bool
    {
        $clear = $this->session->get(static::CLEAR);
        $now = now()->getTimestamp();

        if (is_array($clear) && ($clear['user'] ?? null) === $user->getAuthIdentifier() && $now - ($clear['at'] ?? 0) < static::RECHECK) {
            return false;
        }

        if ($this->holds($user)) {
            return true;
        }

        $this->session->put(static::CLEAR, ['user' => $user->getAuthIdentifier(), 'at' => $now]);

        return false;
    }

    /**
     * Why the user is held, if a reason was given.
     */
    public function reason(Authenticatable&Model $user): ?string
    {
        return PasswordHold::migrated(fn () => $this->query($user)->value('reason'));
    }

    /**
     * The hash of the password the user was held over, by a hold in force
     * or one lifted less than PasswordHold::KEEP_LIFTED_FOR ago: choosing
     * it again changes nothing, however many passwords came in between.
     */
    public function heldPassword(Authenticatable&Model $user): ?string
    {
        $held = PasswordHold::migrated(fn () => PasswordHold::query()->ownedBy($user)
            ->where(fn (Builder $query) => $query->whereNull($query->qualifyColumn('lifted_at'))->orWhere($query->qualifyColumn('lifted_at'), '>=', now()->subDays(PasswordHold::KEEP_LIFTED_FOR)))
            ->value((new PasswordHold)->qualifyColumn('password')));

        return is_string($held) ? $held : null;
    }

    /**
     * Let the user go: their password changed. The hold is kept, lifted,
     * so the password it was placed over is still known for a while.
     * $before is the hash the password had until it changed, which while
     * the hold was in force is the held one: it's kept for a hold placed
     * before holds kept their password, which has none.
     */
    public function lift(Authenticatable&Model $user, ?string $before = null): void
    {
        PasswordHold::migrated(function () use ($user, $before) {
            if (filled($before)) {
                $this->query($user)->whereNull((new PasswordHold)->qualifyColumn('password'))->update(['password' => $before]);
            }

            $this->query($user)->update(['lifted_at' => now()]);
        });
    }

    /**
     * Put a lifted hold back in force, as a reset to the password it was
     * placed over leaves the account where it was.
     */
    public function restore(Authenticatable&Model $user): void
    {
        $hold = PasswordHold::migrated(fn () => PasswordHold::query()->ownedBy($user)->whereNotNull((new PasswordHold)->qualifyColumn('lifted_at'))->first());

        if ($hold !== null && PasswordHold::query()->whereKey($hold->getKey())->whereNotNull('lifted_at')->update(['lifted_at' => null]) > 0) {
            $this->session->forget(static::CLEAR);

            PasswordChangeRequired::dispatch($user, $hold->reason);
        }
    }

    /**
     * Forget the hold altogether: it was a mistake.
     */
    public function cancel(Authenticatable&Model $user): void
    {
        PasswordHold::query()->ownedBy($user)->delete();
    }

    /**
     * The user's hold, if one is in force. The column is named with its
     * table, so SQLite fails without it, as other databases do, rather
     * than reading the name as a string.
     *
     * @return Builder<PasswordHold>
     */
    protected function query(Authenticatable&Model $user): Builder
    {
        return PasswordHold::query()->ownedBy($user)->whereNull((new PasswordHold)->qualifyColumn('lifted_at'));
    }
}
