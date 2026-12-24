<?php

declare(strict_types=1);

namespace Keyring\Changes;

use Carbon\CarbonInterface;
use Closure;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection as EloquentCollection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;
use Keyring\Enums\RefusalReason;
use Keyring\Enums\SessionEndReason;
use Keyring\Events\AuthenticatorRemoved;
use Keyring\Events\PasswordChanged;
use Keyring\Events\PasswordRemovalRefused;
use Keyring\Events\PasswordRemoved;
use Keyring\Events\PasswordReset;
use Keyring\Exceptions\Refused;
use Keyring\Exceptions\SignInChangesFrozen;
use Keyring\Factors\Password;
use Keyring\Factors\SingleSignOn;
use Keyring\KeyringManager;
use Keyring\Models\Authenticator;
use Keyring\Models\SignInChange;
use Keyring\Risk\RiskLocks;
use Keyring\Sessions\Sessions;
use Keyring\Support\PasswordRules;
use Keyring\Support\RowLock;
use Keyring\Support\Throttle;
use LogicException;
use RuntimeException;
use Throwable;

/**
 * What always happens around a new password, whatever the app's action does
 * to validate and save it. Whoever knew the old one shouldn't keep what they
 * did with it: pending email changes are cancelled, and other sessions are
 * signed out. An outstanding reset link goes on working until it's used, as
 * it goes with the address: whoever knows the password could otherwise keep
 * the owner from using one, by changing it.
 */
class PasswordChanges
{
    public function __construct(
        protected ProtectedAttributes $protection,
        protected Sessions $sessions,
        protected EmailChanges $emailChanges,
        protected RiskLocks $locks,
        protected ResetTokens $resetTokens,
        protected Throttle $throttle,
        protected PasswordHolds $holds,
    ) {}

    /**
     * The signed-in user chose a new password, saved by $save. Every other
     * session is signed out, unless they asked to stay signed in elsewhere.
     * Guesses at the old password say nothing about the new one, so the
     * account's sign-in limits start over, as after a reset: a password the
     * cap had got refused elsewhere works again.
     *
     * $current is the password they proved to get here, when they have one.
     * Saving it again as the new one is refused: nothing would have changed,
     * and a user held until they change it would be let go. $new is the
     * password they chose, when it's known: one a hold was placed over is
     * refused too (password_held), before the action runs, even after a
     * change to another lifted the hold (PasswordHolds::heldPassword()), so
     * a change away and straight back doesn't get rid of it. Without $new
     * that isn't caught: a hash can't be checked against another hash.
     *
     * Without $current nobody proved the one before it, so whoever holds a
     * copy of the session could have chosen this one. Like any new sign-in
     * method, it isn't established for
     * "authenticator_changes.established_after" (see UserKeyring::isEstablished()),
     * however long the one before it was there: it freezes the account's
     * sign-in methods, an ifEnrolled() policy doesn't ask for it, and adding
     * a factor doesn't take it. A reset, which proves the address, makes the
     * password established. Where the account counted on the one before it,
     * that's lost, as when it's removed: the account is frozen for as long,
     * and this is what it counts on if it has nothing older to sign in with.
     *
     * The save holds the user's row, and only goes ahead over the password
     * $user was loaded with, the one $current was checked against: a reset
     * or another change that finished since has stored a different one, and
     * this is refused rather than saved over it. Given the request, it's
     * also refused once the request's session has been signed out, as a
     * reset does.
     *
     * Once the action has saved, the other sessions are signed out even if
     * something after it throws, such as something set to run after the
     * commit, cancelling the email changes or clearing the account's limits,
     * and pending email changes, a hold and trusted devices still go, each tried on its own: the failure is thrown after them, and
     * a sign-out that fails as well, as one inside a PostgreSQL transaction
     * the failure aborted would, is reported rather than thrown in its
     * place. $then runs after the sign-out, the same way, and only once the
     * password has changed: not for a save that was rolled back, refused,
     * or that stored the same password again. Keyring's route gives the
     * session its new ID there (Sessions::rotate). PasswordChanged is only
     * dispatched when everything before it worked.
     *
     * @param  Closure(): void  $save
     * @param  (Closure(): void)|null  $then
     *
     * @throws ValidationException
     * @throws AuthenticationException
     */
    public function change(Authenticatable&Model $user, Closure $save, ?string $currentSession, bool $signOutOthers = true, #[\SensitiveParameter] ?string $current = null, ?Request $request = null, ?Closure $then = null, #[\SensitiveParameter] ?string $new = null): void
    {
        $checked = (string) $user->getAuthPassword();

        // The current password again is refused as unchanged, below.
        if ($new !== null && $this->matches($new, $this->holds->heldPassword($user)) && ! $this->matches($new, $checked)) {
            throw ValidationException::withMessages(['password' => __('keyring::keyring.password_held')]);
        }

        // With $current that's seen once it's saved, below.
        if ($current === null && $this->matches($new, $checked)) {
            throw ValidationException::withMessages(['password' => __('keyring::keyring.password_unchanged')]);
        }

        $overChecked = function (Authenticatable&Model $stored, Closure $write) use ($checked, $current, $user): void {
            if (! hash_equals($checked, (string) $stored->getAuthPassword())) {
                throw Refused::because(RefusalReason::InvalidProof, ['current_password' => __('validation.current_password')]);
            }

            // One that the account counted on is gone then. What was new
            // beside it mustn't become what the account began with.
            $isLost = $current === null && $checked !== '' && $this->keyring()->for($user)->takesCurrentPassword();

            $write();

            // Under the same hold as the password, so they go together.
            if ($current === null) {
                $this->datePassword($user, now(), $isLost);
            }
        };

        // Whether the action's write ran: set inside the hold, as soon as it
        // returns. Something run after the commit (an observer or a job set
        // to wait for it) can still throw once the password is saved, and
        // the others mustn't stay signed in for it. A write rolled back
        // after that reads as unchanged in savedOver().
        $wrote = false;
        $changed = null;

        $hold = function (Closure $write) use ($request, $user, $overChecked, &$wrote): void {
            $written = function (Authenticatable&Model $stored) use ($overChecked, $write, &$wrote): void {
                $overChecked($stored, $write);
                $wrote = true;
            };

            $request === null
                ? RowLock::hold($user, fn (?Model $stored) => $stored instanceof Authenticatable ? $written($stored) : throw new AuthenticationException)
                : $this->sessions->whileSignedIn($request, $user, $written);
        };

        // $then runs whether or not the sign-out fails part way, and the
        // sign-out's failure is the one thrown.
        $changedOver = function () use ($signOutOthers, $user, $currentSession, $then): void {
            try {
                if ($signOutOthers) {
                    $this->sessions->because(SessionEndReason::PasswordChanged, fn () => $this->sessions->signOutEverywhere($user, except: $currentSession));
                }
            } catch (Throwable $e) {
                if ($then !== null) {
                    rescue($then);
                }

                throw $e;
            }

            $then?->__invoke();
        };

        try {
            $changed = $this->save($user, $save, old: $current, hold: $hold);

            if (! $changed) {
                throw ValidationException::withMessages(['password' => __('keyring::keyring.password_unchanged')]);
            }

            $this->sessions->distrustDevices($user);
            $this->throttle->clearAccount($user);
        } catch (Throwable $e) {
            // Whatever failed after the save, whoever knew the old password
            // doesn't keep what they started with it: the email change it
            // could have begun, the devices it trusted, and the sessions it
            // signed in. A hold waiting for a new password is
            // let go. Each is tried even when one before it fails. Not when
            // nothing was saved, or the same password was saved again, which
            // changed nothing. The failure is the one thrown.
            if ($changed ?? ($wrote && $this->savedOver($user, $checked, $current))) {
                $this->changedAfterFailure($user, $checked);
                rescue($changedOver);
            }

            throw $e;
        }

        $changedOver();

        PasswordChanged::dispatch($user);
    }

    /**
     * The user proved they own the address with a reset link, and $save set
     * the new password. Every session is signed out, and risk locks and the
     * account's throttle locks are lifted so a lock can't keep the owner out
     * for good. Accounts at identity providers linked to it are unlinked:
     * each stands in for the password, so one an intruder linked would
     * still let them in after it. A second factor stays, since a reset only
     * proves the address and must not be a way around one. Except those of
     * the last "authenticator_changes.established_after" where there's none
     * that's older, with their recovery codes (UserKeyring::goesWithReset()):
     * the password that's reset is what vouched for them, and somebody else
     * may have known it. So $new may only be as short as a second factor
     * allows beside one that stays.
     *
     * $new is the password they sent. When it's the one the account already
     * had, or the one a hold was placed over, the reset goes through like
     * any other, so the form doesn't tell a link's holder that a guess was
     * right, but the hold stays, or is put back in force: the password it's
     * waiting to see the back of is still the password.
     *
     * Once the action has saved, the sessions are signed out and the links
     * unlinked even if something after it throws, such as cancelling the
     * email changes or forgetting the reset links, before the failure is
     * thrown. Noting that the password is now established is best effort.
     *
     * @param  Closure(): void  $save
     */
    public function reset(Authenticatable&Model $user, Closure $save, #[\SensitiveParameter] ?string $new = null): void
    {
        $before = (string) $user->getAuthPassword();

        $this->ensureLongEnoughAlone($user, $new);

        // Whether the action's write returned, as in change().
        $wrote = false;

        try {
            $this->save($user, $save, new: $new, keepHold: true, hold: function (Closure $write) use (&$wrote): void {
                $write();
                $wrote = true;
            });
        } catch (Throwable $e) {
            // Once the action's write has landed, whoever knew the old
            // password is signed out and unlinked whatever failed after it.
            // A stored password that can't be read counts as saved once the
            // write returned, and not before: one that threw, such as one
            // refusing the password, has usually saved nothing. The failure
            // is the one thrown.
            if ($this->savedOver($user, $before, null, unreadable: $wrote)) {
                rescue(fn () => $this->signOutAfterReset($user));
            }

            throw $e;
        }

        // Whoever chose it proved the address: it's the owner's, and
        // established, whoever set the one before it. Only noted, and on
        // its own, so a failure here, or a statement that fails inside a
        // transaction of the caller's, keeps nobody signed in: an account
        // left with the date stays not established, the safer of the two.
        rescue(fn () => (new SignInChange)->getConnection()->transaction(fn () => $this->datePassword($user, null)));

        $this->signOutAfterReset($user);

        $this->locks->unlock($user);
        $this->throttle->clearAccount($user);

        PasswordReset::dispatch($user);
    }

    /**
     * The signed-in user removed their password, having typed it again where
     * the account counts on it (UserKeyring::takesCurrentPassword()). Under
     * the user's row lock, and only over the password $user was loaded with,
     * the one that was checked: a reset or change that finished since is
     * refused, as change() refuses it. Refused too while the account's
     * sign-in methods are frozen and it counts on the password, unless it's
     * $proved as AuthenticatorChanges::remove() has it, or when what's left couldn't sign in and meet the policy (last_factor, on
     * "password"), as removing an authenticator is
     * (AuthenticatorChanges::ensurePasswordMayGo()). Given the request, it's
     * refused once the request's session has been signed out.
     *
     * Once it's gone, whoever knew it doesn't keep what they did with it, as
     * after a change: pending email changes are cancelled, a hold lifted, the
     * devices it trusted no longer trusted, and the other sessions signed out unless $signOutOthers says not.
     * $then runs after the sign-out, as in change(). PasswordRemoved is
     * dispatched, which logs it and emails the user. A user with no
     * password Keyring counts (none stored, or one allowPasswordsWhen()
     * refuses) is refused as a wrong current password is, and nothing
     * changes.
     *
     * @param  (Closure(): void)|null  $then
     *
     * @throws ValidationException
     * @throws SignInChangesFrozen
     * @throws AuthenticationException
     */
    public function remove(Authenticatable&Model $user, ?string $currentSession, bool $signOutOthers = true, ?Request $request = null, ?Closure $then = null, bool $proved = false): void
    {
        $checked = (string) $user->getAuthPassword();

        $take = function (Authenticatable&Model $stored) use ($user, $checked, $proved): void {
            // Changed meanwhile, or never one Keyring counts (none at all,
            // or one allowPasswordsWhen() refuses): nothing typed was it.
            if (! hash_equals($checked, (string) $stored->getAuthPassword()) || ! $this->keyring()->hasPassword($stored)) {
                throw Refused::because(RefusalReason::InvalidProof, ['current_password' => __('validation.current_password')]);
            }

            try {
                $destructive = app(AuthenticatorChanges::class)->ensurePasswordMayGo($user, $proved);
            } catch (SignInChangesFrozen $e) {
                throw new PasswordRemovalRefusal($e, 'frozen');
            } catch (ValidationException $e) {
                throw new PasswordRemovalRefusal($e, 'last_factor');
            }

            $this->erase($user, $destructive);
        };

        try {
            $request === null
                ? RowLock::hold($user, fn (?Model $stored) => $stored instanceof Authenticatable ? $take($stored) : throw new AuthenticationException)
                : $this->sessions->whileSignedIn($request, $user, $take);
        } catch (PasswordRemovalRefusal $refusal) {
            // Out here, once the lock's transaction is over: a log entry
            // written inside it would be rolled back with it.
            PasswordRemovalRefused::dispatch($user, $refusal->reason);

            throw $refusal->refusal;
        }

        $this->afterRemoval($user, $checked, $signOutOthers ? $currentSession : false, $then);
    }

    /**
     * Remove the user's password whatever the policy, the freeze and
     * last_factor would say, for your own code: a support tool, or moving a
     * user or a group to signing in without one. Everything else goes as
     * when the user removes it, and every session of the user is signed
     * out, not only those that signed in with the password: Keyring doesn't
     * keep which proofs a session signed in with, and a password taken away
     * because it can't be trusted shouldn't leave a session it got anyone.
     * Returns whether there was one to remove.
     *
     * The password stays gone until it's set again, with a reset or
     * PUT /user/password. To keep a user from setting one, refuse them with
     * Keyring::allowPasswordsWhen().
     */
    public function forceRemove(Authenticatable&Model $user): bool
    {
        $removed = RowLock::hold($user, function (?Model $stored) use ($user): string|false {
            if (! $stored instanceof Authenticatable || blank($stored->getAuthPassword())) {
                return false;
            }

            // The user as stored, so what's taken is what's there now.
            $user->setRawAttributes($stored->getAttributes(), sync: true);
            $before = (string) $user->getAuthPassword();

            // A password the account didn't count on (none while the app
            // doesn't let them have one) starts no freeze.
            $keyring = $this->keyring()->for($user);
            $password = $keyring->of(Password::KEY)->first();

            $this->erase($user, $password !== null && $keyring->countsOn($password));

            return $before;
        });

        if ($removed === false) {
            return false;
        }

        $this->afterRemoval($user, $removed, null, null);

        return true;
    }

    /**
     * Save the password empty, under the user's lock, with the date of a
     * new one forgotten, and what that does to the account's other
     * sign-in methods (AuthenticatorChanges::passwordRemoved()).
     */
    protected function erase(Authenticatable&Model $user, bool $destructive): void
    {
        $this->protection->changing(fn () => $user->forceFill([$user->getAuthPasswordName() => null])->save(), only: [$user->getAuthPasswordName()]);

        $this->datePassword($user, null);

        app(AuthenticatorChanges::class)->passwordRemoved($user, $destructive);
    }

    /**
     * What follows a removal once the lock is let go, each tried even when
     * one before it fails, the first failure thrown: email changes
     * cancelled, a hold over $before lifted (it's
     * kept, so that password is refused if it's set again, and a reset to
     * it puts the hold back), sessions signed
     * out (every one but $keep's, none when it's false), then $then, and
     * PasswordRemoved only when everything before it worked.
     *
     * @param  (Closure(): void)|null  $then
     */
    protected function afterRemoval(Authenticatable&Model $user, #[\SensitiveParameter] string $before, string|false|null $keep, ?Closure $then): void
    {
        $this->eachThenThrow(
            fn () => $this->emailChanges->cancel($user),
            fn () => $this->holds->lift($user, $before),
            fn () => $keep === false ? null : $this->sessions->because(SessionEndReason::PasswordRemoved, fn () => $this->sessions->signOutEverywhere($user, except: $keep)),
            fn () => $then?->__invoke(),
        );

        PasswordRemoved::dispatch($user);
    }

    /**
     * What a reset takes away once the password is saved. The sign-in
     * methods go before the sessions, so a sign in with one of them that's
     * under way either lands before the sign-out, which ends it, or finds
     * it gone. Then once more, now no session is left to make another: one
     * that was being added while the first look ran, by a session that's
     * now signed out, was saved after it, and is found here. Each is tried
     * even when one before it fails, and the first failure is thrown.
     */
    protected function signOutAfterReset(Authenticatable&Model $user): void
    {
        $this->eachThenThrow(
            fn () => $this->removeAfterReset($user),
            fn () => $this->sessions->because(SessionEndReason::PasswordReset, fn () => $this->sessions->signOutEverywhere($user)),
            fn () => $this->removeAfterReset($user),
        );
    }

    /**
     * Run each step, even when one before it fails, and throw the first
     * failure once they've all run. Any after it are reported.
     */
    protected function eachThenThrow(Closure ...$steps): void
    {
        $failure = null;

        foreach ($steps as $step) {
            try {
                $step();
            } catch (Throwable $e) {
                $failure === null ? $failure = $e : report($e);
            }
        }

        if ($failure !== null) {
            throw $failure;
        }
    }

    /**
     * Whether the stored password is no longer the one the change started
     * from, for a change that failed part way after its write: an action
     * that returned without saving a new one left it as it was, and one
     * that saved $current again changed nothing. One that can't be read
     * counts as $unreadable: saved, by default, so the other sessions go.
     */
    protected function savedOver(Authenticatable&Model $user, #[\SensitiveParameter] string $checked, #[\SensitiveParameter] ?string $current, bool $unreadable = true): bool
    {
        return rescue(function () use ($user, $checked, $current) {
            $stored = (string) $user->newQuery()->whereKey($user->getKey())->first()?->getAuthPassword();

            return ! hash_equals($checked, $stored) && ! $this->matches($current, $stored);
        }, $unreadable);
    }

    /**
     * What a change does once the password is saved, for one that failed
     * before it got there, such as something set to run after the commit
     * throwing: save() and change() stopped short of it. Done again for one
     * that got part of the way, which changes nothing. Each is tried on its
     * own, and a failure is reported, not thrown in place of the change's.
     */
    protected function changedAfterFailure(Authenticatable&Model $user, #[\SensitiveParameter] string $before): void
    {
        rescue(fn () => $this->emailChanges->cancel($user));
        rescue(fn () => $this->holds->lift($user, $before));
        rescue(fn () => $this->sessions->distrustDevices($user));
    }

    /**
     * Note when a password was set from a session without proving the one
     * before it, or forget it (null): see UserKeyring::isEstablished(). And
     * whether that took one the account counted on.
     */
    protected function datePassword(Authenticatable&Model $user, ?CarbonInterface $at, bool $isLost = false): void
    {
        $owner = ['authenticatable_type' => $user->getMorphClass(), 'authenticatable_id' => $user->getKey()];

        $at === null
            ? SignInChange::query()->where($owner)->update(['password_set_at' => null])
            : SignInChange::query()->updateOrCreate($owner, ['password_set_at' => $at, ...$isLost ? ['changed_at' => $at] : []]);
    }

    /**
     * Every link to an identity provider, and what goes with a reset besides
     * (UserKeyring::goesWithReset()). One by one, so each is logged and
     * announced like any other removal. Links go even while the factor isn't
     * registered: one left behind would come back with it.
     */
    protected function removeAfterReset(Authenticatable&Model $user): void
    {
        $goes = $this->goesWithReset($user);

        $this->keyring()->authenticatorModel()::query()
            ->ownedBy($user)
            ->where(fn (Builder $query) => $query->where('factor', SingleSignOn::KEY)->orWhereKey($goes->modelKeys()))
            ->get()
            ->each(function (Authenticator $authenticator) use ($user) {
                $authenticator->setRelation('authenticatable', $user)->delete();
                AuthenticatorRemoved::dispatch($user, $authenticator);
            });
    }

    /**
     * @return EloquentCollection<int, Authenticator>
     */
    protected function goesWithReset(Authenticatable&Model $user): EloquentCollection
    {
        // The link may have been asked for that long ago, when what's just
        // been there for a while now wasn't yet.
        $broker = config('keyring.passwords.broker') ?? config('auth.defaults.passwords');
        $minutes = (int) config("auth.passwords.{$broker}.expire", 60);

        return new EloquentCollection($this->keyring()->for($user)->goesWithReset($minutes * 60)->all());
    }

    /**
     * A password chosen with a reset may be short beside a second factor,
     * which the app's action looks at. Where the reset takes that off, and
     * leaves nothing else the user has, it has to be long enough alone.
     *
     * @throws ValidationException
     */
    protected function ensureLongEnoughAlone(Authenticatable&Model $user, #[\SensitiveParameter] ?string $new): void
    {
        if ($new === null) {
            return;
        }

        $goes = $this->goesWithReset($user);

        if ($goes->isNotEmpty() && $this->keyring()->for($user)->without(...$goes->all())->possessions()->isEmpty()) {
            Validator::make(['password' => PasswordRules::normalize($new)], ['password' => ['min:'.PasswordRules::min()]])->validate();
        }
    }

    /**
     * Run the app's action as a Keyring flow that may change the password and
     * nothing else, and make sure it did: everything that follows (signing
     * out, lifting locks, telling the user) assumes the password changed.
     *
     * A new hash isn't a new password: the same one hashes differently every
     * time. So the answer is whether the password itself changed, as far as
     * can be told: from $old, a password said to have been the account's,
     * checked against the old hash and the new, or from $new, the one that
     * was sent, checked against the old hash and the one a hold was placed
     * over (PasswordHolds::heldPassword()). An account that had no
     * password has nothing to be the same as, but the held password is
     * still no new one. With $keepHold the rest still
     * happens for a password that didn't change, and only the hold is kept.
     *
     * $hold, when given, runs the write: it holds the row while it does.
     * What follows the write takes other rows, and runs once it has let go.
     *
     * @param  Closure(): void  $save
     * @param  (Closure(Closure(): void): void)|null  $hold
     */
    protected function save(Authenticatable&Model $user, Closure $save, #[\SensitiveParameter] ?string $old = null, #[\SensitiveParameter] ?string $new = null, bool $keepHold = false, ?Closure $hold = null): bool
    {
        $before = $user->getAuthPassword();
        $write = fn () => $this->protection->changing($save, only: [$user->getAuthPasswordName()]);

        // Read before the write, so a failure reading it can't come between
        // the write and what has to follow it.
        $held = $new !== null ? $this->holds->heldPassword($user) : null;

        $hold === null ? $write() : $hold($write);

        $after = $user->newQuery()->whereKey($user->getKey())->first()?->getAuthPassword();

        if ($after === $before) {
            throw new LogicException('The password action returned without saving a new password. Throw a ValidationException to refuse it.');
        }

        $heldOver = $this->matches($new, $held);
        $same = ($this->matches($old, $before) && $this->matches($old, $after)) || $this->matches($new, $before) || $heldOver;
        // The held password is no new one, even over none: a removal lifts
        // the hold, and a reset back to it after one puts it back.
        $changed = ! $heldOver && (blank($before) || ! $same);

        if (! $changed && ! $keepHold) {
            return false;
        }

        // Each is tried even when one before it fails. A user held until
        // they chose a new password just did, and one who went back to the
        // password they were held over is held again.
        $this->eachThenThrow(
            fn () => $this->emailChanges->cancel($user),
            // Only a reset uses its link up.
            fn () => $keepHold ? $this->resetTokens->forget($user) : null,
            fn () => match (true) {
                $changed => $this->holds->lift($user, $before),
                $heldOver => $this->holds->restore($user),
                default => null,
            },
        );

        return $changed;
    }

    protected function keyring(): KeyringManager
    {
        return app(KeyringManager::class);
    }

    /**
     * Whether the password is the one the hash was made from. A stored
     * value the hasher won't check (another algorithm's hash, an imported
     * one, a placeholder) matches nothing: the hasher throws for those, and
     * by here the new password is already saved.
     */
    protected function matches(#[\SensitiveParameter] ?string $password, ?string $hash): bool
    {
        if ($password === null || blank($hash)) {
            return false;
        }

        try {
            return Hash::check(PasswordRules::forVerifying($password, $hash), $hash);
        } catch (RuntimeException) {
            return false;
        }
    }
}
