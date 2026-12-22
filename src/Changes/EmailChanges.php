<?php

declare(strict_types=1);

namespace Keyring\Changes;

use Carbon\CarbonInterface;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Str;
use Keyring\Enums\EmailConfirmation;
use Keyring\Enums\SessionEndReason;
use Keyring\Events\AuthenticatorRemoved;
use Keyring\Events\EmailChanged;
use Keyring\Events\EmailChangeRequested;
use Keyring\Events\EmailChangeReverted;
use Keyring\Events\LinkRefused;
use Keyring\Exceptions\MissingNotification;
use Keyring\Exceptions\ReservedAddressException;
use Keyring\Factors\RecoveryCodes;
use Keyring\KeyringManager;
use Keyring\Models\Authenticator;
use Keyring\Models\PendingChange;
use Keyring\Sessions\Sessions;
use Keyring\Support\Duration;
use Keyring\Support\MailText;
use Keyring\Support\RowLock;
use Keyring\Support\Throttle;
use Keyring\Support\Url;
use Throwable;

use function Illuminate\Support\defer;

/**
 * Changing the email address:
 *
 *  1. The user re-verifies (handled by middleware) and asks for a new address.
 *  2. The new address gets a confirmation link. The current address gets a
 *     notice with a "this wasn't me" link, and must confirm too, unless an
 *     established passkey or security key signed for this very address
 *     (FreezeSkips). Nothing the session proved stands in for that, as a
 *     copy of the session has it too.
 *  3. Once confirmed, the change applies, and can still be reverted from the
 *     old address for a while. Meanwhile nobody else can take the old
 *     address. Reverting signs everything out, closes any later changes, and
 *     removes sign-in methods too new to be the owner's for certain. It
 *     leaves the password, whoever set it, so what follows is a reset.
 *
 * Nothing reveals whether the new address belongs to another account.
 */
class EmailChanges
{
    public function __construct(
        protected KeyringManager $keyring,
        protected ProtectedAttributes $protection,
        protected Sessions $sessions,
        protected ReservedAddresses $reserved,
        protected PendingEmailChanges $pending,
        protected Throttle $throttle,
    ) {}

    /**
     * A taken address is asked for like any other, so nothing the account can
     * see (the pending change, the notice to its current address) gives away
     * that it's taken. Only the email to the new address differs, and with no
     * confirmation link sent the change can never apply.
     *
     * $proved says an established passkey or security key signed for this
     * address, so the current one needn't agree. An account without an
     * address needs that: there's nobody else who could.
     */
    public function request(Authenticatable&Model $user, string $email, Request $request, bool $proved = false): ?PendingChange
    {
        $email = $this->keyring->normalizeUsername($email);
        $current = (string) $user->getAttribute($this->attribute());

        if ($email === $this->keyring->normalizeUsername($current)) {
            return null;
        }

        // Before anything is saved: a change whose emails can't be sent could
        // never be confirmed.
        foreach (['confirm_email_change', 'email_change_notice', 'email_address_in_use'] as $type) {
            throw_unless($this->keyring->hasNotification($type), MissingNotification::for($type));
        }

        $taken = $this->taken($user, $email);
        $tokens = ['confirm' => Str::random(48), 'current' => Str::random(48), 'revert' => Str::random(48)];

        $signedInAt = $this->signedInAt($request);
        $needsCurrent = ! $proved;

        $change = $this->keyring->pendingChangeModel()::query()->getConnection()->transaction(function () use ($user, $email, &$current, $tokens, $needsCurrent, $signedInAt, $request) {
            $this->cancel($user);

            // After the change rows and before the user's, the order a
            // confirmation and an undo take them in. An undo ends every
            // session once it has closed the changes it found: a request
            // that was already under way is refused here, and one that got
            // in first has saved its change where the undo's last look
            // closes it. The address is the row's, not the one this request
            // loaded before an undo moved it.
            return $this->sessions->whileSignedIn($request, $user, function (Authenticatable&Model $user) use ($email, &$current, $tokens, $needsCurrent, $signedInAt) {
                $current = (string) $user->getAttribute($this->attribute());

                if ($email === $this->keyring->normalizeUsername($current)) {
                    return null;
                }

                $change = new ($this->keyring->pendingChangeModel())([
                    'attribute' => $this->attribute(),
                    'value' => $email,
                    'previous_value' => $current === '' ? null : $current,
                    'confirm_token' => PendingChange::hashToken($tokens['confirm']),
                    'current_token' => $needsCurrent ? PendingChange::hashToken($tokens['current']) : null,
                    'revert_token' => PendingChange::hashToken($tokens['revert']),
                    'signed_in_at' => $signedInAt,
                    'expires_at' => Duration::fromNow(config('keyring.email_changes.confirmable_for')),
                ]);

                return tap($change->authenticatable()->associate($user))->save();
            });
        });

        if ($change === null) {
            return null;
        }

        // After the response, so timing doesn't give away which case it was.
        defer(function () use ($change, $email, $current, $tokens, $needsCurrent, $taken) {
            $link = fn (string $route, string $token) => Url::route($route, ['change' => $change->id, 'token' => $token]);

            // The typed address is anyone's until it confirms, so it's only
            // mailed so often, whichever accounts ask. Skipped out of sight,
            // like the rest of what happens to it.
            if ($this->throttle->notifying('email_change', 'mail:'.$this->keyring->normalizeUsername($email)) === null) {
                Notification::route('mail', $email)->notify($taken
                    ? $this->keyring->requiredNotification('email_address_in_use')
                    : $this->keyring->requiredNotification('confirm_email_change', [
                        'url' => $link('keyring.email.confirm', $tokens['confirm']),
                        'expiresAt' => $change->expires_at,
                    ]));
            }

            if ($current !== '') {
                Notification::route('mail', $current)->notify($this->keyring->requiredNotification('email_change_notice', [
                    'email' => MailText::maskAddress($email),
                    'revertUrl' => $link('keyring.email.revert', $tokens['revert']),
                    'confirmUrl' => $needsCurrent ? $link('keyring.email.confirm', $tokens['current']) : null,
                ]));
            }
        });

        EmailChangeRequested::dispatch($user, $change);

        return $change;
    }

    /**
     * Handle a confirmation from either address.
     */
    public function confirm(PendingChange $change, #[\SensitiveParameter] string $token): EmailConfirmation
    {
        $result = RowLock::hold($change, function (?PendingChange $change) use ($token) {
            // An account that can't be loaded can't have the change applied,
            // so the press isn't recorded either: a link answered as no good
            // has done nothing.
            if ($change === null || ! $change->isPending()) {
                return EmailConfirmation::Invalid;
            }

            $this->lockOwner($change);

            if ($change->user() === null) {
                return EmailConfirmation::Invalid;
            }

            if ($change->matches('confirm_token', $token)) {
                $change->confirmed_at ??= now();
            } elseif ($change->matches('current_token', $token)) {
                $change->current_confirmed_at ??= now();
            } else {
                return EmailConfirmation::Invalid;
            }

            $change->save();

            return match (true) {
                ! $change->isReady() => EmailConfirmation::NeedsOtherAddress,
                $this->apply($change) => EmailConfirmation::Applied,
                default => EmailConfirmation::Invalid,
            };
        });

        $change = $change->fresh();

        if ($result === EmailConfirmation::Applied && ($user = $change?->user())) {
            $this->endOtherSessions($user);

            EmailChanged::dispatch($user, $change);
        }

        if ($result === EmailConfirmation::Invalid) {
            $this->refused('email_change_confirm', $change, $token, 'confirm_token', 'current_token');
        }

        return $result;
    }

    /**
     * "This wasn't me": put the address back, close every later change, remove
     * sign-in methods that weren't established when the change was asked for,
     * and sign out everywhere. The address goes back even when it was a
     * later change that moved it, since the link for an earlier, cancelled
     * one still works. Returns whether the link was good.
     */
    public function revert(PendingChange $change, #[\SensitiveParameter] string $token): bool
    {
        $reverted = RowLock::hold($change, function (?PendingChange $change) use ($token) {
            if ($change === null || ! $change->canRevert() || ! $change->matches('revert_token', $token)) {
                return false;
            }

            // Later changes are closed first. That waits for one being
            // confirmed right now, so whether the address moved is read
            // after it has, and none can move it once this has looked. The
            // user's row is locked after them, as a confirmation holds its
            // change while it waits for the user, and only to be written.
            $this->closeLaterChanges($change);

            if ($moved = $this->movedAddress($change)) {
                $this->lockOwner($change);
            }

            // Whatever state the account is in: one that was deactivated
            // since still gets its address back, ready for when it's
            // restored. With no account left there's nothing to undo, and
            // the link isn't spent on saying there was.
            $user = $change->owner();

            if ($user === null) {
                return false;
            }

            if ($moved) {
                RowLock::hold($user, fn (?Model $user) => $user !== null && $this->protection->changing(
                    fn () => $user->forceFill([$change->attribute => $change->previous_value])->save(),
                ));
            }

            $change->forceFill(['reverted_at' => now()])->save();

            // As the account now is: what's removed is announced to the
            // address that was just put back, not the one taken off.
            $this->removeAuthenticatorsAddedSince($change->owner() ?? $user, $change);

            return true;
        });

        $change = $change->fresh();

        if ($reverted && ($user = $change?->owner())) {
            $this->sessions->because(SessionEndReason::EmailChangeUndone, fn () => $this->sessions->signOutEverywhere($user));

            // Once more, now no session is left to make another. A request
            // that was under way while the undo ran either waited for the
            // sign-out and was refused, or saved what it was saving before
            // it: a later change, or a sign-in method, that the first look
            // was too early to find.
            $this->closeLaterChanges($change);
            $this->removeAuthenticatorsAddedSince($user, $change);

            EmailChangeReverted::dispatch($user, $change);
        }

        if (! $reverted) {
            $this->refused('email_change_revert', $change, $token, 'revert_token');
        }

        return $reverted;
    }

    /**
     * The change an emailed link names. A link for one that doesn't exist
     * is a 404 as before, and goes on record: it was made up, or its change
     * was pruned long ago.
     *
     * @param  'email_change_confirm'|'email_change_revert'  $link
     *
     * @throws ModelNotFoundException<PendingChange>
     */
    public function fromLink(string $id, string $link): PendingChange
    {
        $change = $this->keyring->pendingChangeModel()::query()->find($id);

        if ($change === null) {
            LinkRefused::dispatch($link, 'unknown');

            throw new ModelNotFoundException()->setModel($this->keyring->pendingChangeModel(), $id);
        }

        return $change;
    }

    /**
     * Put a link that did nothing on record, against the account it was
     * for: its token was wrong, or it was the right one for a change that's
     * over (expired, cancelled, already used or undone). Said once the lock
     * is released, so the entry isn't rolled back with anything.
     *
     * @param  'confirm_token'|'current_token'|'revert_token'  ...$columns
     */
    protected function refused(string $link, ?PendingChange $change, #[\SensitiveParameter] string $token, string ...$columns): void
    {
        $known = $change !== null && array_any($columns, fn (string $column) => $change->matches($column, $token));

        LinkRefused::dispatch($link, $known ? 'ended' : 'token', $change?->owner());
    }

    /**
     * Cancel every change still waiting for confirmation, e.g. after the
     * account was recovered with a password reset. Its "this wasn't me" link
     * keeps working until the change would have expired.
     */
    public function cancel(Authenticatable&Model $user): void
    {
        $this->pending->cancel($user);
    }

    public function pending(Authenticatable&Model $user): ?PendingChange
    {
        return $this->pending->current($user);
    }

    /**
     * When the user's email last changed (or was changed back), for recovery
     * risk checks.
     */
    public function lastChangedAt(Authenticatable&Model $user): ?Carbon
    {
        $times = $this->changesOf($user)
            ->whereNotNull('applied_at')
            ->get(['applied_at', 'reverted_at'])
            ->flatMap(fn (PendingChange $change) => [$change->applied_at, $change->reverted_at])
            ->filter();

        return $times->isEmpty() ? null : Carbon::parse($times->max());
    }

    /**
     * When this session signed in, in the app's timezone like every stored
     * time it's compared with.
     */
    protected function signedInAt(Request $request): ?CarbonInterface
    {
        $signedInAt = $this->sessions->current($request)?->authenticatedAt;

        return $signedInAt === null ? null : now()->setTimestamp($signedInAt);
    }

    /**
     * Whoever else was signed in shouldn't keep the account once the address
     * has moved: other sessions end, unless the app opted out. The browser
     * that confirmed keeps its own, under a new ID, only if it's the account's.
     */
    protected function endOtherSessions(Authenticatable&Model $user): void
    {
        // The current request, not one captured at boot (Octane).
        $request = request();
        $here = $request->hasSession() && $this->signedInAs($user);

        // The browser here moves on from the record the sign-out kept even
        // when the sign-out fails part way, as the sessions it ended stay
        // ended. The sign-out's failure is the one thrown.
        try {
            if (config('keyring.email_changes.sign_out_others')) {
                $this->sessions->because(SessionEndReason::EmailChanged, fn () => $this->sessions->signOutEverywhere($user, except: $here ? $this->sessions->current($request)?->id : null));
            }
        } catch (Throwable $e) {
            if ($here) {
                rescue(fn () => $this->sessions->rotate($request));
            }

            throw $e;
        }

        if ($here) {
            $this->sessions->rotate($request);
        }
    }

    protected function signedInAs(Authenticatable&Model $user): bool
    {
        $found = $this->keyring->guard()->user();

        return $found instanceof Model && $found->is($user);
    }

    /**
     * Apply inside the confirm transaction, only if the address is still the
     * one the change was requested from.
     */
    protected function apply(PendingChange $change): bool
    {
        $user = $change->user();

        return $user !== null && RowLock::hold($user, function (?Model $user) use ($change) {
            if (
                $user === null
                || $this->keyring->normalizeUsername((string) $user->getAttribute($change->attribute)) !== $this->keyring->normalizeUsername((string) $change->previous_value)
                || $this->taken($user, $change->value)
            ) {
                $change->forceFill(['cancelled_at' => now()])->save();

                return false;
            }

            try {
                // Savepoint so a concurrent unique/reserved collision leaves
                // the outer lock transaction clean to cancel the change.
                $user->getConnection()->transaction(fn () => $this->protection->changing(fn () => $user->forceFill([
                    $change->attribute => $change->value,
                    ...(array_key_exists('email_verified_at', $user->getAttributes()) ? ['email_verified_at' => now()] : []),
                ])->save()));
            } catch (UniqueConstraintViolationException|ReservedAddressException) {
                $change->forceFill(['cancelled_at' => now()])->save();

                return false;
            }

            $change->forceFill([
                'applied_at' => now(),
                'revertable_until' => Duration::fromNow(config('keyring.email_changes.revertable_for')),
            ])->save();

            $this->sessions->distrustDevices($user);

            return true;
        });
    }

    /**
     * Lock the row of the user a change belongs to, before anything is read
     * without a lock. The first plain read in a transaction fixes what
     * MariaDB and MySQL show it from then on, and MariaDB (from 11.6.2)
     * refuses to lock a row that has changed since. The other rows a change
     * needs are locked before this one.
     */
    protected function lockOwner(PendingChange $change): void
    {
        $change->authenticatable()->withoutGlobalScopes()->lockForUpdate()->first();
    }

    /**
     * Whether this change, or one asked for after it, moved the address and
     * hasn't been reverted. Read with a lock, so it sees a confirmation that
     * finished since the revert's transaction began.
     */
    protected function movedAddress(PendingChange $change): bool
    {
        return $this->changesBeside($change)
            ->where($change->getKeyName(), '>=', $change->getKey()) // ULIDs sort by creation
            ->whereNotNull('applied_at')
            ->whereNull('reverted_at')
            ->lockForUpdate()
            ->first() !== null;
    }

    /**
     * Later changes were made by whoever had the account; their links must
     * not be able to move the address away again.
     */
    protected function closeLaterChanges(PendingChange $change): void
    {
        $this->changesBeside($change)
            ->where($change->getKeyName(), '>', $change->getKey()) // ULIDs sort by creation
            ->whereNull('reverted_at')
            ->update(['cancelled_at' => now(), 'revertable_until' => now()]);
    }

    /**
     * The moment before which a sign-in method had been on the account long
     * enough, at the given time, to count as its owner's. That's
     * "authenticator_changes.established_after", as everywhere. A longer
     * "email_changes.established_after" goes back further. A shorter one
     * doesn't count: what an undo leaves mustn't be newer than what counts.
     */
    protected function establishedBefore(CarbonInterface $at): CarbonInterface
    {
        return $at->copy()->subSeconds(max(
            Duration::seconds(config('keyring.authenticator_changes.established_after')),
            Duration::seconds(config('keyring.email_changes.established_after') ?? 0),
        ));
    }

    /**
     * Since when a sign-in method could be the work of whoever asked for the
     * change: it wasn't established yet when they asked, or it was added
     * after their session signed in.
     */
    protected function unestablishedSince(PendingChange $change): CarbonInterface
    {
        $asked = $change->created_at ?? now();

        return ($change->signed_in_at ?? $asked)->min($this->establishedBefore($asked));
    }

    /**
     * Everything added since a sign-in method could be the work of whoever
     * asked for the change (unestablishedSince()), whatever else is on the
     * account: an older second factor may have been taken off by now. Except
     * what a younger account began with (UserKeyring::beganWith()).
     *
     * One by one, so each removal is logged and announced. Recovery codes
     * go too when what's removed was the last factor they recover, as they
     * do when the user removes it: left behind, a code would stand where
     * that factor stood.
     */
    protected function removeAuthenticatorsAddedSince(Authenticatable&Model $user, PendingChange $change): void
    {
        $stays = $this->keyring->for($user)->beganWith($change->created_at ?? now());

        $removed = $this->keyring->authenticatorModel()::query()
            ->ownedBy($user)
            ->where('created_at', '>=', $this->unestablishedSince($change))
            ->whereKeyNot($stays->pluck('id')->all())
            ->get()
            ->each(function (Authenticator $authenticator) use ($user) {
                $authenticator->delete();
                AuthenticatorRemoved::dispatch($user, $authenticator);
            });

        $keyring = $this->keyring->for($user)->refresh();

        if ($removed->isEmpty() || $keyring->hasFactorToRecover() || $keyring->unregistered() !== []) {
            return;
        }

        $keyring->of(RecoveryCodes::KEY)->each(function (Authenticator $codes) use ($user) {
            $codes->delete();
            AuthenticatorRemoved::dispatch($user, $codes);
        });
    }

    protected function taken(Authenticatable&Model $user, string $email): bool
    {
        // Without global scopes: a soft deleted account still holds its address.
        return $user->newQuery()->withoutGlobalScopes()->where($this->attribute(), $email)->whereKeyNot($user->getKey())->exists()
            || $this->reserved->has($email, except: $user);
    }

    /**
     * The changes of the same user, found by the change's own columns, so
     * they can be locked before the user is read (lockOwner()).
     *
     * @return Builder<PendingChange>
     */
    protected function changesBeside(PendingChange $change): Builder
    {
        return $this->keyring->pendingChangeModel()::query()
            ->where($change->only('authenticatable_type', 'authenticatable_id'))
            ->where('attribute', $this->attribute());
    }

    /**
     * @return Builder<PendingChange>
     */
    protected function changesOf(Authenticatable&Model $user): Builder
    {
        return $this->pending->of($user);
    }

    protected function attribute(): string
    {
        return $this->keyring->email();
    }
}
