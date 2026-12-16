<?php

declare(strict_types=1);

namespace Keyring\Changes;

use ArgumentCountError;
use Carbon\CarbonImmutable;
use Closure;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Illuminate\Support\Collection;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;
use Keyring\Contracts\Enrollable;
use Keyring\Contracts\PrimaryFactor;
use Keyring\Enums\Category;
use Keyring\Enums\FreezeReason;
use Keyring\Enums\Purpose;
use Keyring\Enums\RefusalReason;
use Keyring\Events\AuthenticatorAdded;
use Keyring\Events\AuthenticatorRemovalRefused;
use Keyring\Events\AuthenticatorRemoved;
use Keyring\Events\EnrollmentRefused;
use Keyring\Events\RecoveryCodesGenerated;
use Keyring\Exceptions\PasswordRequired;
use Keyring\Exceptions\Refused;
use Keyring\Exceptions\SignInChangesFrozen;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\KeyringManager;
use Keyring\Login\Attempt;
use Keyring\Models\Authenticator;
use Keyring\Models\SignInChange;
use Keyring\Sessions\Sessions;
use Keyring\Support\AddressStep;
use Keyring\Support\Duration;
use Keyring\Support\FactorCheck;
use Keyring\Support\PasswordRules;
use Keyring\Support\RowLock;
use Keyring\Support\Throttle;
use Keyring\UserKeyring;

/**
 * Adding, changing and removing a user's authenticators, and the rules that
 * keep what's left usable.
 */
class AuthenticatorChanges
{
    /**
     * In a factor's meta: add() saved it without the password checked for
     * it, so a copy of a session could have added it. UserKeyring::reachable()
     * never asks for one with it before it's established.
     */
    public const string ADDED_WITHOUT_PASSWORD = 'added_without_password';

    public function __construct(
        protected KeyringManager $keyring,
        protected Sessions $sessions,
        protected FactorCheck $checks,
    ) {}

    /**
     * Save a newly confirmed authenticator. A factor that allows one per user
     * replaces the old one, the first sign-in method becomes the default, and
     * the first extra factor comes with recovery codes (as does one added
     * once they've run out), whose plain codes are returned to show once.
     * An emailed code isn't a factor, so it comes with none: there would be
     * nothing for them to recover. Nor does a factor that only starts a sign
     * in, like an identity provider, which is never the default either.
     *
     * Replacing recovery codes or a factor the account counts on is refused
     * while the account is frozen(), unless $ignoreFreeze says otherwise.
     * That's for an app's own support tools, never a user's say-so. So is
     * $proved, for a request that proved an established method for this
     * change (see FreezeSkips), but not where the account would rest on the
     * new one alone after it (UserKeyring::wouldRestOnNew()). Replacing a
     * factor freezes it in turn. New recovery codes don't: the account has
     * all that it had, and someone who lost a device makes those first, to
     * take it off after.
     *
     * A factor added to an account that has no established second factor
     * needs the password, typed for this enrollment, and so does a step to
     * an address of its own: see needsPassword().
     * $passwordConfirmed says it was, as the enrollment routes check with
     * confirmPassword() when it begins. Your own code passes it once it has
     * made sure who it's adding for some other way. A factor saved without
     * it keeps that (ADDED_WITHOUT_PASSWORD): a copy of a session could
     * have added it, so an ifEnrolled() policy never asks for it until it's
     * established, whatever happens to the password since (see
     * UserKeyring::reachable()).
     *
     * With the request it came in, the session that asked has to still be
     * signed in when it's saved: one ended while the request ran (an email
     * change undone, say) adds nothing.
     *
     * @return list<string>|null
     *
     * @throws AuthenticationException
     * @throws PasswordRequired
     * @throws SignInChangesFrozen
     */
    public function add(Authenticatable&Model $user, Enrollable $factor, Authenticator $authenticator, ?Request $request = null, bool $ignoreFreeze = false, bool $passwordConfirmed = false, bool $proved = false): ?array
    {
        $isRecovery = $factor->key() === RecoveryCodes::KEY;
        // One that can only start a sign in, like an identity provider, is
        // never asked for as a second step: no code would stand in for it,
        // and it's never the one a challenge offers first.
        $challengeable = ! $factor instanceof PrimaryFactor || $factor->answersChallenges();
        $recoverable = $challengeable && array_any($factor->categories($authenticator), fn (Category $category) => $category->authenticates());
        $recovery = null;

        // One change to a user's sign-in methods at a time, so two can't each
        // find the account unfrozen or generate competing recovery code sets.
        $save = fn (): ?array => $authenticator->getConnection()->transaction(function () use ($factor, $user, $authenticator, $isRecovery, $challengeable, $recoverable, $ignoreFreeze, $passwordConfirmed, $proved): ?array {
            $keyring = $this->keyring->for($user);

            // Checked again here, where no other change can come between: a
            // factor that was established when the enrollment began may have
            // gone since.
            if (! $passwordConfirmed && $this->addsLikeAFactor($factor, $authenticator) && $this->needsPasswordFor($user, $keyring)) {
                throw $this->passwordRequired();
            }

            $recovery = ! $isRecovery && $recoverable && ! $keyring->hasRecoveryCodes() ? $this->recoveryCodes() : null;
            $replaced = $factor->multiple() ? collect() : $keyring->of($factor->key());
            $lost = $recovery === null ? $replaced : $replaced->merge($keyring->of(RecoveryCodes::KEY));

            $destructive = $this->ensureMayLose($user, $keyring, $lost, $ignoreFreeze, $proved, fn () => ! $isRecovery && $keyring->wouldRestOnNew($keyring->without(...$replaced->all()), replaced: true))
                && ! $isRecovery
                && ! $keyring->restsOnWhatItBeganWith(...$replaced->all());

            $replaced->each->delete();

            // New recovery codes are upkeep, not a change of sign-in method.
            // Any other new one may be asked for at sign in, so browsers
            // that signed in without it stop counting as known for the rate
            // limits, and get no codes of their own, until they sign in
            // again. Devices stay trusted unless something was replaced.
            if (! $isRecovery && $replaced->isNotEmpty()) {
                $this->sessions->distrustDevices($user);
            } elseif (! $isRecovery) {
                app(Throttle::class)->forgetBrowsers($user);
            }

            if (! $passwordConfirmed && $this->addsLikeAFactor($factor, $authenticator)) {
                $authenticator->withMeta(self::ADDED_WITHOUT_PASSWORD, true);
            }

            $remaining = $replaced->isEmpty() ? $keyring : $keyring->without(...$replaced->all());
            $hasDefault = $remaining->default() !== null
                || $this->keyring->authenticatorModel()::query()
                    ->ownedBy($user)
                    ->where('is_default', true)
                    ->exists();
            $this->save($user, $authenticator, default: ! $isRecovery && $challengeable && ! $hasDefault);

            if ($recovery !== null) {
                $keyring->of(RecoveryCodes::KEY)->each->delete();
                $this->save($user, $recovery['authenticator']);
            }

            if ($destructive) {
                $this->recordChange($user);
            }

            return $recovery;
        });

        try {
            $recovery = $request === null ? RowLock::hold($user, $save) : $this->sessions->whileSignedIn($request, $user, $save);
        } catch (SignInChangesFrozen $e) {
            // Out here, once the lock's transaction is over: a log entry
            // written inside it would be rolled back with it.
            EnrollmentRefused::dispatch($user, $factor->key(), 'frozen');

            throw $e;
        } catch (PasswordRequired $e) {
            EnrollmentRefused::dispatch($user, $factor->key(), 'password');

            throw $e;
        }

        $isRecovery
            ? RecoveryCodesGenerated::dispatch($user, $authenticator)
            : AuthenticatorAdded::dispatch($user, $authenticator);

        if ($recovery !== null) {
            RecoveryCodesGenerated::dispatch($user, $recovery['authenticator']);
        }

        return $recovery['codes'] ?? null;
    }

    /**
     * Refuse to start adding a factor that would replace something the
     * account counts on while it's frozen, such as new recovery codes, so
     * the user isn't shown codes that can't be saved. add() checks again.
     *
     * @throws SignInChangesFrozen
     */
    public function ensureMayAdd(Authenticatable&Model $user, Enrollable $factor): void
    {
        $keyring = $this->keyring->for($user);

        if (! $factor->multiple() && $keyring->of($factor->key())->contains($keyring->countsOn(...))) {
            $freeze = $this->frozen($user);

            if ($freeze !== null) {
                EnrollmentRefused::dispatch($user, $factor->key(), 'frozen');

                throw new SignInChangesFrozen($freeze);
            }
        }
    }

    /**
     * Whether adding the factor takes the user's password, typed again for
     * it. A session alone could otherwise give a password-only account a
     * second factor its owner doesn't have, and then they'd be asked for it
     * at every sign in, or, for a passkey, have someone else able to sign
     * in without the password at all. A password reset wouldn't undo it.
     *
     * So it's needed when the factor is one (not recovery codes or an
     * emailed code), or a step to an address of its own, like a code by
     * text message to a number given now (AddressStep::bringsItsOwnAddress()),
     * and the account has no established second factor:
     * only a password, or factors that are as new as one a session could
     * have added first. A recent verification doesn't count, since whoever
     * copied the session has that too.
     *
     * An account without a password, or whose app doesn't register the
     * password factor, has nothing to type, and adds one on the fresh
     * verification alone: a passkey it signs in with is a second factor
     * once it's established, and one that isn't yet can't be told from one
     * a session added. So does an account whose only password is a first
     * one set from a session and not established yet (see
     * UserKeyring::isEstablished()): whoever set it could type it, so it
     * proves nothing, and a factor added with it is no more asked for than
     * one added without.
     */
    public function needsPassword(Authenticatable&Model $user, Enrollable $factor): bool
    {
        $authenticator = new ($this->keyring->authenticatorModel())(['factor' => $factor->key()]);

        return $this->addsLikeAFactor($factor, $authenticator) && $this->needsPasswordFor($user, $this->keyring->for($user));
    }

    /**
     * Check the password typed for adding the factor, under the password's
     * rate limits. A wrong one counts as a failed password, and goes on
     * record as one would at a step-up.
     *
     * @throws ValidationException
     */
    public function confirmPassword(Authenticatable&Model $user, Enrollable $factor, Request $request, #[\SensitiveParameter] ?string $password): void
    {
        if (! is_string($password) || $password === '') {
            EnrollmentRefused::dispatch($user, $factor->key(), 'password');

            throw $this->passwordRequired();
        }

        $passwords = $this->keyring->factor(Password::KEY);

        $checked = $this->checks->check(
            $request,
            Attempt::start(Purpose::Confirm, $user),
            $passwords,
            new Collection([Authenticator::virtual($passwords, $user, __('Password'))]),
            ['password' => $password],
            'password',
        );

        if ($checked === null) {
            EnrollmentRefused::dispatch($user, $factor->key(), 'password');

            throw Refused::because(RefusalReason::InvalidProof, ['password' => __('validation.current_password')]);
        }
    }

    protected function needsPasswordFor(Authenticatable&Model $user, UserKeyring $keyring): bool
    {
        $established = $keyring->established();

        return $established->of(Password::KEY)->isNotEmpty() && ! $established->hasSecondFactor();
    }

    /**
     * Whether adding the authenticator is guarded as adding a factor is:
     * it's a factor, or a step to an address of its own, which whoever adds
     * it chooses (AddressStep::bringsItsOwnAddress()).
     */
    protected function addsLikeAFactor(Enrollable $factor, Authenticator $authenticator): bool
    {
        return $this->isFactor($factor, $authenticator) || AddressStep::bringsItsOwnAddress($factor, $authenticator);
    }

    /**
     * Whether the authenticator would be a factor of its own: not recovery
     * codes, or a step like an emailed code.
     */
    protected function isFactor(Enrollable $factor, Authenticator $authenticator): bool
    {
        return $factor->key() !== RecoveryCodes::KEY
            && array_any($factor->categories($authenticator), fn (Category $category) => $category->authenticates());
    }

    protected function passwordRequired(): PasswordRequired
    {
        return PasswordRequired::withMessages(['password' => __('keyring::keyring.password_to_add_factor')]);
    }

    /**
     * Why the user's established sign-in methods and recovery codes can't be
     * removed, replaced or renamed just now, and until when, or null when
     * they can. An account is frozen for "authenticator_changes.established_after"
     * after a factor is added, or a password is set from a session without
     * typing the one before it (see PasswordChanges::change()), as for any
     * new sign-in method, and after one it counted on is removed or
     * replaced, so whoever got into a session can't add a factor of their
     * own and then take away the owner's. What the account doesn't count on
     * (UserKeyring::countsOn()) can always be removed or replaced, and new
     * recovery codes don't freeze anything. What a younger account began
     * with is kept as anything established is.
     */
    public function frozen(Authenticatable&Model $user): ?Freeze
    {
        $for = Duration::seconds(config('keyring.authenticator_changes.established_after'));
        $cutoff = Duration::ago(config('keyring.authenticator_changes.established_after'));
        $keyring = $this->keyring->for($user);
        $unregistered = $keyring->unregistered();
        $unregisteredAdded = $unregistered === []
            ? collect()
            : $this->keyring->authenticatorModel()::query()
                ->ownedBy($user)
                ->confirmed()
                ->whereIn('factor', $unregistered)
                ->where('created_at', '>', $cutoff)
                ->get();
        $added = $keyring->all()
            ->reject(fn (Authenticator $authenticator) => $authenticator->factor === RecoveryCodes::KEY || $keyring->isEstablished($authenticator))
            ->concat($unregisteredAdded)
            ->max(fn (Authenticator $authenticator) => $authenticator->created_at?->getTimestamp());
        $changed = $keyring->signInChange()?->changed_at;

        return collect([
            $added === null ? null : new Freeze(FreezeReason::NewAuthenticator, CarbonImmutable::createFromTimestamp($added, now()->getTimezone())->addSeconds($for)),
            $changed === null ? null : new Freeze(FreezeReason::RecentChange, CarbonImmutable::instance($changed)->addSeconds($for)),
        ])
            ->filter(fn (?Freeze $freeze) => $freeze !== null && $freeze->until->isFuture())
            ->sortBy(fn (Freeze $freeze) => $freeze->until->getTimestamp())
            ->last();
    }

    /**
     * Whether losing these takes something the account counts on, refused
     * while it's frozen. $proved lets it past, unless $restsOnNew says that
     * the account would rest on something new after it.
     *
     * @param  iterable<Authenticator>  $lost
     * @param  (Closure(): bool)|null  $restsOnNew
     *
     * @throws SignInChangesFrozen
     */
    protected function ensureMayLose(Authenticatable&Model $user, UserKeyring $keyring, iterable $lost, bool $ignoreFreeze, bool $proved = false, ?Closure $restsOnNew = null, string $key = 'authenticator'): bool
    {
        $destructive = collect($lost)->contains($keyring->countsOn(...));

        if ($destructive && ! $ignoreFreeze && ($freeze = $this->frozen($user)) !== null) {
            $provable = $restsOnNew === null || ! $restsOnNew();

            if (! $proved || ! $provable) {
                throw new SignInChangesFrozen($freeze, $key, $provable);
            }
        }

        return $destructive;
    }

    /**
     * Start the freeze over: the account just lost something it counted on.
     * What else was there by now was beside it, and stays new if it was
     * (UserKeyring::counted()).
     */
    protected function recordChange(Authenticatable&Model $user): void
    {
        SignInChange::query()->updateOrCreate(
            ['authenticatable_type' => $user->getMorphClass(), 'authenticatable_id' => $user->getKey()],
            ['changed_at' => now()],
        );
    }

    /**
     * Rename an authenticator, or make it (or stop it being) the default.
     *
     * Renaming one the account counts on is refused while the account is
     * frozen(), unless $ignoreFreeze says otherwise (see add()): otherwise
     * a session could give the owner's key a name that makes it look like
     * the one to remove, or its own the name of the owner's. Renaming a
     * newer one, or choosing the default, always works.
     *
     * @param  array{name?: string, default?: bool}  $changes
     *
     * @throws SignInChangesFrozen
     */
    public function update(Authenticator $authenticator, array $changes, bool $ignoreFreeze = false): void
    {
        $user = $authenticator->user();

        RowLock::hold($user, function () use ($user, $authenticator, $changes, $ignoreFreeze) {
            // As it is now, under the lock: a default picked since it was
            // loaded would otherwise leave setting it here looking like no
            // change, and not saved.
            $authenticator->refresh();

            $keyring = $this->keyring->for($user);

            if (array_key_exists('name', $changes) && $changes['name'] !== $authenticator->name) {
                $this->ensureMayLose($user, $keyring, [$authenticator], $ignoreFreeze);
            }

            // Clear every other default row on this owner (including disabled
            // or unconfirmed rows) so at most one row holds is_default = true.
            if ($changes['default'] ?? false) {
                $this->keyring->authenticatorModel()::query()
                    ->ownedBy($user)
                    ->where('is_default', true)
                    ->whereKeyNot($authenticator->getKey())
                    ->update(['is_default' => false]);
            }

            $authenticator->fill(Arr::only($changes, 'name'));

            if (array_key_exists('default', $changes)) {
                $authenticator->is_default = (bool) $changes['default'];
            }

            $authenticator->save();
        });
    }

    /**
     * Remove an authenticator, unless that would leave the user unable to
     * sign in the way their policy requires. One removal per user runs at a
     * time, so two at once can't each count on the other's authenticator
     * still being there.
     *
     * Removing a factor the account counts on, or its recovery codes, is
     * refused while the account is frozen(), unless $ignoreFreeze says
     * otherwise, and freezes it in turn. That's for an app's own support
     * tools, never a user's say-so. So is $proved, for a request that
     * proved an established method for this removal (see FreezeSkips), but
     * not where the account would rest on something new after it
     * (UserKeyring::wouldRestOnNew()). A factor the account doesn't count
     * on can always go, so the owner can remove one someone else added.
     *
     * @throws ValidationException
     * @throws SignInChangesFrozen
     */
    public function remove(Authenticatable&Model $user, string $id, #[\SensitiveParameter] ?string $password = null, bool $ignoreFreeze = false, bool $proved = false): Authenticator
    {
        // A password given is checked before the lock, so a wrong one stays
        // counted whatever happens to the removal: the lock's transaction
        // would roll the count back with it. One that's missing is asked
        // for once the removal is otherwise allowed.
        $checkedHash = $password !== null && $password !== ''
            && ($owned = $this->owned($user, $id)) !== null
            && $this->takesPasswordToLose($keyring = $this->keyring->for($user), $owned)
            && $this->ensurePasswordStandsAlone($user, $password, $keyring->counts($owned))
                ? (string) $user->getAuthPassword()
                : null;

        [$authenticator, $removed, $frozen] = RowLock::hold($user, function (?Model $stored) use ($user, $id, $ignoreFreeze, $proved, $checkedHash) {
            if (! $stored instanceof Authenticatable) {
                throw new AuthenticationException;
            }

            // The user as stored, under the lock: a password set or removed
            // since the request loaded them is the one that counts.
            $user->setRawAttributes($stored->getAttributes(), sync: true);

            $authenticator = $this->owned($user, $id);

            if ($authenticator === null) {
                return [null, false, null];
            }

            $keyring = $this->keyring->for($user);
            [$left, $cascade] = $this->leftAfter($keyring, $authenticator);

            try {
                $destructive = $this->ensureMayLose($user, $keyring, [$authenticator], $ignoreFreeze, $proved, fn () => $keyring->wouldRestOnNew($left));
            } catch (SignInChangesFrozen $e) {
                return [$authenticator, false, $e];
            }

            $policy = $this->keyring->policy($user, Attempt::start(Purpose::Login, $user));

            if (! $left->canSignIn() || (! $policy->onlyIfEnrolled && ! $left->canMeet($policy))) {
                return [$authenticator, false, null];
            }

            // Without a password checked above against the hash still stored
            // now, removing what's now the last second factor asks for one.
            $passwordStillChecked = $checkedHash !== null && hash_equals($checkedHash, (string) $stored->getAuthPassword());

            if (! $passwordStillChecked && $this->takesPasswordToLose($keyring, $authenticator)) {
                throw $this->passwordToRemove();
            }

            $this->take($user, $keyring, [$authenticator, ...$cascade], $destructive);

            return [$authenticator, true, null];
        });

        // Refused out here, once the lock's transaction is over: a log entry
        // written inside it would be rolled back with it.
        if ($authenticator === null) {
            $this->keyring->authenticatorModel()::refuse($user, $id);
        }

        if ($frozen !== null) {
            AuthenticatorRemovalRefused::dispatch($user, $authenticator, 'frozen');

            throw $frozen;
        }

        if (! $removed) {
            AuthenticatorRemovalRefused::dispatch($user, $authenticator);

            throw ValidationException::withMessages(['authenticator' => __('keyring::keyring.last_factor')]);
        }

        AuthenticatorRemoved::dispatch($user, $authenticator);

        return $authenticator;
    }

    /**
     * Whether the user's password may go, asked under the user's lock by
     * PasswordChanges::remove(), with the rules a removal goes by: refused
     * while the account is frozen when the account counts on the password,
     * unless it's $proved, as remove() has it, and when what's left couldn't
     * sign in and meet the policy ("last_factor"). Returns whether losing it
     * is destructive, so the freeze starts over once it's gone.
     *
     * @internal
     *
     * @throws SignInChangesFrozen
     * @throws ValidationException
     */
    public function ensurePasswordMayGo(Authenticatable&Model $user, bool $proved = false): bool
    {
        $keyring = $this->keyring->for($user);
        $password = $keyring->of(Password::KEY)->first();

        // Asked only of someone who has one: the caller checked.
        if ($password === null) {
            return false; // @codeCoverageIgnore
        }

        $left = $keyring->withoutPassword();
        $destructive = $this->ensureMayLose($user, $keyring, [$password], ignoreFreeze: false, proved: $proved, restsOnNew: fn () => $keyring->wouldRestOnNew($left), key: 'password');
        $policy = $this->keyring->policy($user, Attempt::start(Purpose::Login, $user));

        if (! $left->canSignIn() || (! $policy->onlyIfEnrolled && ! $left->canMeet($policy))) {
            throw ValidationException::withMessages(['password' => __('keyring::keyring.last_factor')]);
        }

        return $destructive;
    }

    /**
     * What losing the password does to the rest of the account, under the
     * user's lock: the devices it trusted stop being trusted, and the freeze
     * starts over when the account counted on it.
     *
     * @internal
     */
    public function passwordRemoved(Authenticatable&Model $user, bool $destructive): void
    {
        $this->sessions->distrustDevices($user);

        if ($destructive) {
            $this->recordChange($user);
        }
    }

    /**
     * Remove an authenticator whatever the policy, the freeze and the
     * password would say, as Keyring's own removal does everything else:
     * its failures in a row and the recovery codes that only backed it up
     * go with it, the user's devices stop being trusted, the freeze starts
     * over when it was established, and always for one of a factor the app
     * doesn't have, and AuthenticatorRemoved is dispatched for it, once,
     * which writes the security log and emails the user. For your own code
     * once it knows who it's dealing with, such as after a password reset
     * that should take away every other sign-in method. Never for a user's
     * say-so: remove() is for that.
     *
     * Returns what was removed, the recovery codes that went with it
     * included, or nothing for an ID that isn't one of the user's. As after
     * any change, $user->keyring->refresh() before reading it again in the
     * same request.
     *
     * @return list<Authenticator>
     */
    public function forceRemove(Authenticatable&Model $user, string $id): array
    {
        $removed = RowLock::hold($user, function () use ($user, $id) {
            $authenticator = $this->owned($user, $id, registeredOnly: false);

            if ($authenticator === null) {
                return [];
            }

            $keyring = $this->keyring->for($user);
            // One of a factor the app doesn't have can't say whether it was
            // counted on, so it's taken to be, as the freeze fails closed.
            $destructive = ! $this->keyring->hasFactor($authenticator->factor)
                || $this->ensureMayLose($user, $keyring, [$authenticator], ignoreFreeze: true);
            [, $cascade] = $this->leftAfter($keyring, $authenticator);

            return $this->take($user, $keyring, [$authenticator, ...$cascade], $destructive);
        });

        // Announced once, as any removal is: the recovery codes that went
        // with it go unannounced, as they do when the user removes it.
        if ($removed !== []) {
            AuthenticatorRemoved::dispatch($user, $removed[0]);
        }

        return $removed;
    }

    /**
     * Remove every one of the user's authenticators of a factor, such as
     * "sso" for the accounts linked at identity providers, as forceRemove()
     * removes each: one at a time, each in its own lock. An empty factor is
     * refused, as a mistake rather than every one: forceRemoveAll() removes
     * every one.
     *
     * @return list<Authenticator>
     *
     * @throws InvalidArgumentException for an empty factor
     */
    public function forceRemoveFactor(Authenticatable&Model $user, string $factor): array
    {
        if ($factor === '') {
            throw new InvalidArgumentException('forceRemoveFactor() needs a factor; use forceRemoveAll() to remove every one.');
        }

        return $this->forceRemoveEach($user, $factor);
    }

    /**
     * Remove every one of the user's authenticators, as forceRemove()
     * removes each: one at a time, each in its own lock. It takes no
     * factor: one passed anyway, as an earlier shape of it took, is refused
     * rather than ignored, which would remove every one.
     *
     * @return list<Authenticator>
     *
     * @throws ArgumentCountError when given a factor
     */
    public function forceRemoveAll(Authenticatable&Model $user): array
    {
        if (func_num_args() > 1) {
            throw new ArgumentCountError('forceRemoveAll() takes no factor; use forceRemoveFactor() to remove every one of a factor.');
        }

        return $this->forceRemoveEach($user, null);
    }

    /**
     * Remove each of the user's authenticators, or each of a factor, as
     * forceRemove() removes it. Unconfirmed ones too, as forceRemove()
     * takes them. The factor is compared here rather than in the query, so
     * it matches exactly, as the Rust and Go ports match it, whatever the
     * database's collation.
     *
     * @return list<Authenticator>
     */
    protected function forceRemoveEach(Authenticatable&Model $user, ?string $factor): array
    {
        // Recovery codes last, so they go with the last factor they back
        // up, as they would if the user removed it, rather than on their own.
        $ids = $this->keyring->authenticatorModel()::query()
            ->ownedBy($user)
            ->orderByRaw('factor = ?', [RecoveryCodes::KEY])
            ->orderBy('id')
            ->toBase()
            ->get(['id', 'factor'])
            ->filter(fn (object $row) => $factor === null || $row->factor === $factor)
            ->pluck('id');

        return $ids->flatMap(fn (string $id) => $this->forceRemove($user, $id))->values()->all();
    }

    /**
     * Delete what's lost, stop trusting the user's devices, and start the
     * freeze over when the account counted on any of it. Not where it goes
     * on resting on what it began with: that would be new then too
     * (UserKeyring::restsOnWhatItBeganWith()). Under the user's row lock.
     *
     * @param  list<Authenticator>  $gone
     * @return list<Authenticator>
     */
    protected function take(Authenticatable&Model $user, UserKeyring $keyring, array $gone, bool $destructive): array
    {
        $destructive = $destructive && ! $keyring->restsOnWhatItBeganWith(...$gone);

        collect($gone)->each->delete();
        $this->sessions->distrustDevices($user);

        if ($destructive) {
            $this->recordChange($user);
        }

        return $gone;
    }

    /**
     * What's left once the authenticator is removed, and the recovery codes
     * that go with it. Recovery codes are only useful while there's a second
     * factor to recover, so they go too when this was the last one. The
     * policy is checked against what will actually be left.
     *
     * @return array{UserKeyring, list<Authenticator>}
     */
    protected function leftAfter(UserKeyring $keyring, Authenticator $authenticator): array
    {
        $remaining = $keyring->without($authenticator);
        $cascade = ($remaining->hasFactorToRecover() || $remaining->unregistered() !== [])
            ? []
            : array_values($remaining->of(RecoveryCodes::KEY)->all());

        return [$remaining->without(...$cascade), $cascade];
    }

    /**
     * Whether losing it leaves the password on its own, which has to be
     * typed for that. Not one the account doesn't count on yet: its owner
     * may not be who set it.
     */
    protected function takesPasswordToLose(UserKeyring $keyring, Authenticator $authenticator): bool
    {
        return $keyring->takesCurrentPassword()
            && $keyring->hasSecondFactor()
            && ! $this->leftAfter($keyring, $authenticator)[0]->hasSecondFactor();
    }

    /**
     * The password may have been as short as min_with_mfa while it had a
     * second factor beside it. On its own it needs min_without_mfa, and only
     * the user can say how long it is, so removing the last second factor
     * takes it, typed again. Beside one the account doesn't count on it was
     * alone already, so then its length is no reason to keep that. It's checked under the password's rate limits,
     * and a wrong one counts as a failed password, as one would at a
     * step-up. True once it's checked, false when the user has none to
     * sign in with.
     *
     * @throws ValidationException
     */
    protected function ensurePasswordStandsAlone(Authenticatable&Model $user, #[\SensitiveParameter] string $password, bool $counted = true): bool
    {
        if (! $this->hasPassword($user)) {
            return false;
        }

        $passwords = $this->keyring->factor(Password::KEY);

        $checked = $this->checks->check(
            app(Request::class),
            Attempt::start(Purpose::Confirm, $user),
            $passwords,
            new Collection([Authenticator::virtual($passwords, $user, __('Password'))]),
            ['password' => $password],
            'password',
        );

        if ($checked === null) {
            throw Refused::because(RefusalReason::InvalidProof, ['password' => __('keyring::keyring.password_to_remove_last_factor')]);
        }

        $min = PasswordRules::min();

        if ($counted && mb_strlen(PasswordRules::normalize($password)) < $min) {
            throw ValidationException::withMessages(['password' => __('keyring::keyring.password_too_short_alone', ['min' => $min])]);
        }

        return true;
    }

    /**
     * Whether the user has a password to sign in with: one is set, and the
     * app registers the password factor.
     */
    protected function hasPassword(Authenticatable&Model $user): bool
    {
        return $this->keyring->hasPassword($user);
    }

    protected function passwordToRemove(): ValidationException
    {
        return ValidationException::withMessages(['password' => __('keyring::keyring.password_to_remove_last_factor')]);
    }

    /**
     * One of the user's authenticators. Asking for any other is a 404, and
     * goes on record.
     */
    public function find(Authenticatable&Model $user, string $id): Authenticator
    {
        return $this->owned($user, $id) ?? $this->keyring->authenticatorModel()::refuse($user, $id);
    }

    protected function owned(Authenticatable&Model $user, string $id, bool $registeredOnly = true): ?Authenticator
    {
        $authenticator = $this->keyring->authenticatorModel()::query()
            ->ownedBy($user)
            ->find($id)
            ?->setRelation('authenticatable', $user);

        if ($authenticator === null || ($registeredOnly && ! $this->keyring->hasFactor($authenticator->factor))) {
            return null;
        }

        return $authenticator;
    }

    /**
     * A fresh set of recovery codes to hand out with the first extra factor.
     *
     * @return array{codes: list<string>, authenticator: Authenticator}|null
     */
    protected function recoveryCodes(): ?array
    {
        $factor = $this->keyring->registered()->get(RecoveryCodes::KEY);

        if (! $factor instanceof RecoveryCodes) {
            return null;
        }

        ['codes' => $codes, 'secret' => $secret] = $factor->generate();

        return ['codes' => $codes, 'authenticator' => $factor->make($secret)];
    }

    protected function save(Authenticatable&Model $user, Authenticator $authenticator, bool $default = false): void
    {
        $authenticator->authenticatable()->associate($user);
        $authenticator->forceFill(['confirmed_at' => now(), 'is_default' => $default])->save();
    }
}
