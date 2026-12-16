<?php

declare(strict_types=1);

namespace Keyring;

use Carbon\CarbonInterface;
use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Collection;
use Keyring\Changes\AuthenticatorChanges;
use Keyring\Contracts\Factor;
use Keyring\Contracts\PrimaryFactor;
use Keyring\Enums\Category;
use Keyring\Enums\Purpose;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\SingleSignOn;
use Keyring\Login\Requirement;
use Keyring\Login\Verification;
use Keyring\Models\Authenticator;
use Keyring\Models\SignInChange;
use Keyring\Support\AddressStep;
use Keyring\Support\Duration;

/**
 * Everything a user can sign in with, across every registered factor.
 */
class UserKeyring
{
    /** @var Collection<int, Authenticator>|null */
    protected ?Collection $authenticators = null;

    /** @var Collection<int, Authenticator>|null */
    protected ?Collection $stored = null;

    /** The user's row in keyring_sign_in_changes, or false until it's been looked up. */
    protected SignInChange|false|null $change = false;

    /** The moment isEstablished() goes by, when it isn't now. */
    protected ?CarbonInterface $at = null;

    public function __construct(
        public readonly Authenticatable&Model $user,
        protected KeyringManager $keyring,
    ) {}

    /**
     * The keys of factors the user has authenticators for that aren't
     * registered. Keyring can't check those, so it won't sign the user in
     * without them.
     *
     * @return list<string>
     */
    public function unregistered(): array
    {
        return array_values($this->stored()
            ->reject(fn (Authenticator $authenticator) => $this->keyring->hasFactor($authenticator->factor))
            ->map(fn (Authenticator $authenticator) => $authenticator->factor)
            ->unique()
            ->all());
    }

    /**
     * @return Collection<int, Authenticator>
     */
    protected function stored(): Collection
    {
        return $this->stored ??= $this->keyring->authenticatorModel()::query()
            ->ownedBy($this->user)
            ->confirmed()
            ->get()
            ->each(fn (Authenticator $authenticator) => $authenticator->setRelation('authenticatable', $this->user));
    }

    /**
     * Every confirmed authenticator, defaults first, then by factor priority.
     *
     * @return Collection<int, Authenticator>
     */
    public function all(): Collection
    {
        return $this->authenticators ??= $this->load();
    }

    /**
     * The authenticator offered first for an extra factor.
     */
    public function default(): ?Authenticator
    {
        return $this->all()->first(fn (Authenticator $authenticator) => $authenticator->is_default && ! $authenticator->isVirtual() && $this->answers($authenticator))
            ?? $this->all()->first(fn (Authenticator $authenticator) => ! $authenticator->isVirtual() && $this->answers($authenticator));
    }

    /**
     * Whether a challenge or a step-up could ask for it: anything but a
     * factor whose proof is who it identified, like an identity provider.
     * A step-up ($purpose Confirm) can still send the user back to the
     * provider of a single sign-on link (SingleSignOn::confirms()).
     */
    public function answers(Authenticator $authenticator, ?Purpose $purpose = null): bool
    {
        $factor = $authenticator->factor();

        return ! $factor instanceof PrimaryFactor
            || $factor->answersChallenges()
            || ($purpose === Purpose::Confirm && $factor instanceof SingleSignOn && $factor->confirms($authenticator));
    }

    /**
     * @return Collection<int, Authenticator>
     */
    public function of(string $factor): Collection
    {
        return $this->all()->where('factor', '===', $factor)->values();
    }

    public function find(?string $id): ?Authenticator
    {
        return $id === null ? null : $this->all()->first(fn (Authenticator $authenticator) => $authenticator->id === $id);
    }

    public function has(Category $category): bool
    {
        return $this->all()->contains(
            fn (Authenticator $authenticator) => in_array($category, $authenticator->factor()->categories($authenticator), true),
        );
    }

    /**
     * Whether the user has a real second factor. A password used with one
     * may be shorter. Recovery codes aren't one to rely on, and an emailed
     * code isn't a factor at all (Category::Address).
     */
    public function hasSecondFactor(): bool
    {
        return $this->withoutFallbacks()->canMeet(Requirement::aal2());
    }

    /**
     * Whether the user has a factor recovery codes can stand in for: anything
     * stored that is one, besides the codes themselves. An emailed code
     * isn't: the inbox it goes to is how the account is recovered anyway.
     * Nor is a linked identity provider, which is never asked for as a
     * second step.
     */
    public function hasFactorToRecover(): bool
    {
        return $this->all()->contains(fn (Authenticator $authenticator) => $this->isFactor($authenticator) && $this->answers($authenticator));
    }

    /**
     * Whether the user has any recovery codes left.
     */
    public function hasRecoveryCodes(): bool
    {
        return $this->of(RecoveryCodes::KEY)->contains(fn (Authenticator $set) => $set->factor()->categories($set) !== []);
    }

    /**
     * Whether a recovery code has been used since the set was made. NIST
     * SP 800-63B-4 (Sec. 4.2.1.1) has a used code replaced with a new one.
     * Only the user can save new codes, so this is for the app to send them
     * to make a new set, and stays true until they have.
     */
    public function shouldReplaceRecoveryCodes(): bool
    {
        return $this->of(RecoveryCodes::KEY)->contains(fn (Authenticator $set) => $set->meta(RecoveryCodes::USED_AT) !== null);
    }

    /**
     * The keyring without recovery codes: a way back in, not a factor to
     * rely on.
     */
    public function withoutFallbacks(): static
    {
        return $this->without(...$this->of(RecoveryCodes::KEY)->all());
    }

    /**
     * Whether the account has had the authenticator long enough to count on
     * it: for "authenticator_changes.established_after". Only factors,
     * steps to an address of their own, like a code by text message
     * (AddressStep::bringsItsOwnAddress()), recovery codes and the password
     * can be anything else. An emailed code always is, and so is a
     * password, unless it was set from a session without typing the one
     * before it, that long ago or less (see PasswordChanges::change()):
     * whoever holds a copy of the session could have chosen that one.
     */
    public function isEstablished(Authenticator $authenticator): bool
    {
        if (! $this->isFactor($authenticator)
            && ! in_array($authenticator->factor, [RecoveryCodes::KEY, Password::KEY], true)
            && ! AddressStep::bringsItsOwnAddress($authenticator->factor(), $authenticator)) {
            return true;
        }

        return $authenticator->created_at === null
            || $authenticator->created_at->lte(($this->at ?? now())->copy()->subSeconds(Duration::seconds(config('keyring.authenticator_changes.established_after'))));
    }

    /**
     * The keyring without the factors that aren't established yet: what
     * policies like noDowngrade() go by, so that a factor added from a
     * stolen session can sign in, but can't shut out the owner's.
     */
    public function established(): static
    {
        return $this->only($this->isEstablished(...));
    }

    /**
     * The keyring with only what the account counts on, which decides what
     * a confirm asks of its owner, and is all that can answer it: what's
     * established, and what was added with the password typed while that
     * was all that guarded the account. Anything else that's newer may have
     * been added by whoever holds a copy of a session. It signs in, and
     * that's all. Recovery codes are kept: a confirm only takes one of a
     * new set beside another factor.
     *
     * An account that's younger has nothing established to sign in with.
     * It counts on what it began with: the oldest that signs in alone, and
     * what was there before that. A step like an emailed code isn't that,
     * and nor is an account at a provider the app no longer has. One at a
     * provider that can't be built just now still is (hasWayIn()). Nor is
     * what was there already when the account last lost something it
     * counted on, which forceRemove() can leave, or a password set over
     * one it counted on (PasswordChanges::change()): that was new beside it.
     * What came in the same second is: support gave it in place of what it
     * took. A password wins from anything else of that second, as whoever
     * adds something at the same moment didn't set it.
     */
    public function counted(): static
    {
        $counted = $this->only($this->countsByItself(...));

        if ($counted->hasWayIn()) {
            return $counted;
        }

        $lostAt = $this->signInChange()?->changed_at;
        $isFirst = fn (Authenticator $authenticator) => $authenticator->created_at !== null && ($lostAt === null || $authenticator->created_at->gte($lostAt));
        $first = $this->all()->filter(fn (Authenticator $authenticator) => $isFirst($authenticator) && $this->isWayIn($authenticator));
        $began = $first->min(fn (Authenticator $authenticator) => $authenticator->created_at?->getTimestamp());
        $isPassword = $first->contains(fn (Authenticator $authenticator) => $authenticator->factor === Password::KEY && $authenticator->created_at?->getTimestamp() === $began);

        return $this->only(fn (Authenticator $authenticator) => $this->countsByItself($authenticator)
            || $authenticator->created_at === null
            || ($began !== null && $isFirst($authenticator) && ($authenticator->created_at->getTimestamp() < $began
                || ($authenticator->created_at->getTimestamp() === $began && (! $isPassword || $authenticator->factor === Password::KEY)))));
    }

    /**
     * Whether the account counts on it: one of counted().
     */
    public function counts(Authenticator $authenticator): bool
    {
        return $this->counted()->all()->contains(fn (Authenticator $counted) => $this->isSame($counted, $authenticator));
    }

    /**
     * The password, and a code that's mailed to sign in, have no ID.
     */
    private function isSame(Authenticator $one, Authenticator $other): bool
    {
        return $one->isVirtual() || $other->isVirtual()
            ? $one->isVirtual() && $other->isVirtual() && $one->factor === $other->factor
            : $one->id === $other->id;
    }

    /**
     * Whether losing it is a change to be careful after, refused while the
     * account is frozen (AuthenticatorChanges::frozen()): a factor, recovery
     * codes with some left, the password, or a step to an address of its
     * own (AddressStep::bringsItsOwnAddress()), which the owner's sign ins
     * go through as they would a factor. Once it's established, or for an
     * account with nothing established, when it's what that began with. Not
     * an emailed code, which goes to the account's own address. An account
     * at a provider is guarded for as long as it's what the account can
     * count on to sign in (isWayIn()): also while the provider can't be
     * built, and not once the app no longer has it.
     *
     * @internal
     */
    public function countsOn(Authenticator $authenticator): bool
    {
        $isGuarded = match (true) {
            $authenticator->factor() instanceof SingleSignOn => $this->isWayIn($authenticator),
            AddressStep::bringsItsOwnAddress($authenticator->factor(), $authenticator) => true,
            default => array_any($this->wouldProve($authenticator)->categories, fn (Category $category) => $category->authenticates()),
        };

        return $isGuarded && ($this->isEstablished($authenticator) || (! $this->established()->hasWayIn() && $this->counts($authenticator)));
    }

    /**
     * Whether the account's only way in is what it began with, and that
     * stays when these go. Then the moment they went says nothing of what's
     * new (counted()): it would make that way in new as well. Nor does the
     * freeze need it, as that way in isn't established, so the account is
     * frozen already.
     *
     * @internal
     */
    public function restsOnWhatItBeganWith(Authenticator ...$without): bool
    {
        return ! $this->only($this->countsByItself(...))->hasWayIn()
            && $this->counted()->all()->contains(fn (Authenticator $counted) => $this->isWayIn($counted) && ! array_any($without, fn (Authenticator $gone) => $this->isSame($gone, $counted)));
    }

    /**
     * Whether it counts whatever else is on the account.
     */
    protected function countsByItself(Authenticator $authenticator): bool
    {
        return $authenticator->factor === RecoveryCodes::KEY
            || $this->isEstablished($authenticator)
            || ($authenticator->meta(AuthenticatorChanges::ADDED_WITHOUT_PASSWORD) !== true && $this->addsFactorsWithPassword());
    }

    /**
     * Whether choosing another password, or removing it, takes the one
     * there is. One set from a session without typing the one before it may
     * not be the owner's to know until it's established, unless it's all
     * the account counts on.
     */
    public function takesCurrentPassword(): bool
    {
        return $this->counted()->of(Password::KEY)->isNotEmpty();
    }

    /**
     * Whether something new would have to take the place of what's lost, as
     * the only way in or the only second factor, when this is what's left:
     * the account doesn't count on that yet. $replaced says something new
     * comes in its place that isn't in $left.
     *
     * @internal
     */
    public function wouldRestOnNew(UserKeyring $left, bool $replaced = false): bool
    {
        $counted = $this->counted();
        $stays = $left->only($left->countsByItself(...));

        return ($counted->canSignIn() && ! $stays->canSignIn() && ($replaced || $left->canSignIn()))
            || ($counted->possessions()->isNotEmpty() && $stays->possessions()->isEmpty() && ($replaced || $left->possessions()->isNotEmpty()));
    }

    /**
     * Everything that proves something the user has, without recovery codes.
     *
     * @internal
     *
     * @return Collection<int, Authenticator>
     */
    public function possessions(): Collection
    {
        return $this->withoutFallbacks()->all()
            ->filter(fn (Authenticator $authenticator) => in_array(Category::Possession, $this->wouldProve($authenticator)->categories, true))
            ->values();
    }

    /**
     * The keyring without what shows that the user has something, and that
     * the page for $purpose can't ask for (answers()): they'd be kept
     * waiting for it.
     *
     * @internal
     */
    public function withPossessionsToAnswer(Purpose $purpose): static
    {
        return $this->only(fn (Authenticator $authenticator) => $this->answers($authenticator, $purpose)
            || ! in_array(Category::Possession, $this->wouldProve($authenticator)->categories, true));
    }

    /**
     * What a password reset takes off the account besides its identity
     * providers: the second factors and steps that weren't established $ago
     * seconds ago, and the recovery codes that back up nothing without
     * them. Beside a second factor that was, only what signs in by itself:
     * the rest may be what the owner has left, and gets nobody in alone.
     * One of a factor that isn't registered may be either, so it goes when
     * it's new. Nothing is new with "authenticator_changes.established_after"
     * at 0. It goes by what's stored, and needs nothing else of the account.
     *
     * @internal
     *
     * @return Collection<int, Authenticator>
     */
    public function goesWithReset(int $ago): Collection
    {
        $settles = Duration::seconds(config('keyring.authenticator_changes.established_after'));

        if ($settles === 0) {
            return new Collection;
        }

        [$known, $unknown] = $this->stored()->partition(fn (Authenticator $authenticator) => $this->keyring->hasFactor($authenticator->factor));
        $stored = clone ($this, ['authenticators' => $known->values()]);
        $then = clone ($stored, ['at' => now()->subSeconds($ago)]);

        $hasOlder = $then->established()->possessions()->isNotEmpty();
        $stays = fn (Authenticator $authenticator) => $authenticator->factor === SingleSignOn::KEY
            || $then->isEstablished($authenticator)
            || ($hasOlder && ! $stored->isWayIn($authenticator));
        $left = $stored->only($stays);

        return $stored->all()
            ->filter(fn (Authenticator $authenticator) => ! $stays($authenticator) || ($authenticator->factor === RecoveryCodes::KEY && ! $left->hasFactorToRecover()))
            ->concat($unknown->filter(fn (Authenticator $authenticator) => $authenticator->created_at?->gt(now()->subSeconds($settles + $ago)) === true))
            ->values();
    }

    /**
     * What a younger account began with, as it was at that moment: an undo
     * of what was asked for then leaves it, as it may be all that its owner
     * has. None where something was established to sign in with, or where
     * the account lost something it counted on since: then what's left may
     * not be the owner's.
     *
     * @internal
     *
     * @return Collection<int, Authenticator>
     */
    public function beganWith(CarbonInterface $at): Collection
    {
        $lostAt = $this->signInChange()?->changed_at;
        $then = clone ($this->only(fn (Authenticator $authenticator) => $authenticator->isVirtual() || $authenticator->created_at?->lte($at) === true), ['at' => $at]);

        return $then->established()->hasWayIn() || $lostAt?->gte($at) === true
            ? new Collection
            : $then->counted()->all()->reject(fn (Authenticator $authenticator) => $authenticator->isVirtual())->values();
    }

    /**
     * The verifications of something in this keyring. A code of a set that
     * this session has replaced since isn't one of the new set, so it's
     * there also where that was left out.
     *
     * @internal
     *
     * @param  list<Verification>  $verifications
     * @return list<Verification>
     */
    public function verificationsOf(array $verifications): array
    {
        return array_values(array_filter($verifications, fn (Verification $verification) => $verification->ofReplacedCodes
            ? $this->stored()->contains($verification->isOf(...))
            : $this->all()->contains($verification->isOf(...))));
    }

    /**
     * The keyring without recovery codes that aren't established.
     *
     * @internal
     */
    public function withoutNewRecoveryCodes(): static
    {
        return $this->only(fn (Authenticator $authenticator) => $authenticator->factor !== RecoveryCodes::KEY || $this->isEstablished($authenticator));
    }

    /**
     * The user's row of what changed in how they sign in, looked up once.
     *
     * @internal
     */
    public function signInChange(): ?SignInChange
    {
        return $this->change === false
            ? $this->change = SignInChange::query()->ownedBy($this->user)->first()
            : $this->change;
    }

    /**
     * @param  Closure(Authenticator): bool  $keep
     */
    protected function only(Closure $keep): static
    {
        return clone ($this, ['authenticators' => $this->all()->filter($keep)->values()]);
    }

    /**
     * Whether it's a stored factor, rather than recovery codes or a step
     * like an emailed code.
     */
    protected function isFactor(Authenticator $authenticator): bool
    {
        return ! $authenticator->isVirtual()
            && $authenticator->factor !== RecoveryCodes::KEY
            && array_any($authenticator->factor()->categories($authenticator), fn (Category $category) => $category->authenticates());
    }

    /**
     * Whether the user's authenticators could, together, meet the requirement.
     */
    public function canMeet(Requirement $requirement): bool
    {
        return $requirement->isMetBy($this->provable());
    }

    /**
     * The requirement as far as the user's authenticators can meet it: all
     * of it when they can, else the strongest version they can give.
     * Recovery codes aren't counted on, or a user with nothing else beyond
     * one factor would spend a code every time.
     *
     * Only established authenticators decide how much that is: otherwise a
     * key added from a stolen session would raise what an ifEnrolled()
     * policy asks, as a factor of a new kind or as a phishing-resistant,
     * device-bound or attested key, and the owner, who doesn't have it,
     * would be shut out. A new one still counts toward meeting it when it's
     * used, and is offered beside the rest. A first password set from a
     * session isn't established either, so it's never asked for until it
     * is.
     *
     * The exception is an account whose new factors took its password to
     * add (see AuthenticatorChanges::needsPassword()): one with an
     * established password and no established second factor. A copy of a
     * session can't add one there, so the owner's own new factor is asked
     * for, as a factor and nothing more until it's established. Except one
     * AuthenticatorChanges::add() saved without the password checked for it
     * (ADDED_WITHOUT_PASSWORD): one added before the account had a password,
     * or while its only one was new from a session, proves
     * nothing about who added it, whatever the password is now. A factor
     * your own code saves some other way, as an import does, isn't marked.
     */
    public function reachable(Requirement $requirement): Requirement
    {
        $keyring = $this->withoutFallbacks();
        $provable = array_values($keyring->only($keyring->countsByItself(...))->all()->map($keyring->provableNow(...))->all());

        // An emailed code that signs in isn't a step: it stands in for the
        // password, so it never makes the whole of a requirement reachable,
        // which would ask for it beside the password. limitedTo() plans it.
        $steps = array_values(array_filter($provable, fn (Verification $verification) => ! $verification->signsIn));

        return $requirement->isMetBy($steps) ? $requirement : $requirement->limitedTo($provable);
    }

    /**
     * Whether adding a factor takes the password, typed for it: the account
     * has an established one and no established second factor.
     * AuthenticatorChanges asks the same.
     */
    protected function addsFactorsWithPassword(): bool
    {
        $established = $this->established();

        return $established->of(Password::KEY)->isNotEmpty() && ! $established->hasSecondFactor();
    }

    /**
     * What the authenticator would prove, as far as the account can count
     * on it yet (wouldProve()): a key that isn't established is a factor
     * and nothing more.
     */
    protected function provableNow(Authenticator $authenticator): Verification
    {
        $verification = $this->wouldProve($authenticator);

        return $this->isEstablished($authenticator)
            ? $verification
            : new Verification($verification->factor, $verification->authenticator, $verification->categories, at: $verification->at, authenticatedAt: $verification->authenticatedAt);
    }

    /**
     * Whether a confirm could meet the requirement: what the session
     * already proved, built on as the confirm does, with everything the
     * confirm page can ask for (answers()). Without that, the user would
     * prove what they can and still be stuck.
     *
     * @param  list<Verification>  $proved
     */
    public function canConfirm(Requirement $requirement, array $proved = []): bool
    {
        return $requirement->isMetBy([...$proved, ...$this->askable(Purpose::Confirm)]);
    }

    /**
     * What the page for $purpose could add: what each authenticator it
     * can ask for (answers()) would prove (wouldProve()). canConfirm() and
     * codeCouldFinish() both go by it, and Detours through canConfirm(),
     * so what they say a confirm can give is what the page offers.
     *
     * @return list<Verification>
     */
    protected function askable(?Purpose $purpose): array
    {
        return array_values($this->all()
            ->filter(fn (Authenticator $authenticator) => $this->answers($authenticator, $purpose))
            ->map($this->wouldProve(...))
            ->all());
    }

    /**
     * The keyring without what can never count toward a fresh verification
     * (Requirement::freshlyProved()): a single sign-on link whose sign ins
     * are never fresh, like GitHub's by default.
     */
    public function freshlyProvable(): static
    {
        return $this->without(...$this->all()
            ->filter(fn (Authenticator $authenticator) => $this->wouldProve($authenticator)->provedAtIfKnown() === null)
            ->all());
    }

    /**
     * What each authenticator would prove, if the user verified them all.
     *
     * @return list<Verification>
     */
    protected function provable(): array
    {
        return array_values($this->all()->map($this->wouldProve(...))->all());
    }

    /**
     * What verifying the authenticator would prove: as its factor says
     * now, except that a single sign-on link knows whether it can ever
     * count as recent (SingleSignOn::wouldProve()), and proves nothing at a
     * provider the app no longer has.
     */
    protected function wouldProve(Authenticator $authenticator): Verification
    {
        $factor = $authenticator->factor();

        return match (true) {
            ! $factor instanceof SingleSignOn => Verification::of($authenticator),
            $factor->hasProvider($authenticator) => $factor->wouldProve($authenticator),
            default => Verification::of($authenticator, categories: [], authenticatedAt: Verification::UNKNOWN),
        };
    }

    /**
     * Authenticators that would bring the verifications closer to the
     * requirement. These are what a challenge or a step-up offers, so a
     * factor that can only start a login isn't among them, except a single
     * sign-on link on a step-up ($purpose Confirm), as answers() says, and
     * only where what it proves counts: never toward a fresh verification
     * when its sign ins are never fresh.
     *
     * @param  list<Verification>  $verifications
     * @return Collection<int, Authenticator>
     */
    public function usefulFor(Requirement $requirement, array $verifications, ?Purpose $purpose = null): Collection
    {
        $used = array_filter(array_map(fn (Verification $verification) => $verification->authenticator ?? $verification->factor, $verifications));

        return $this->all()
            ->reject(fn (Authenticator $authenticator) => in_array($authenticator->id, $used, true))
            ->filter(fn (Authenticator $authenticator) => $this->answers($authenticator, $purpose))
            ->filter(fn (Authenticator $authenticator) => $requirement->wouldProgress($verifications, $this->wouldProve($authenticator)))
            ->reject(fn (Authenticator $authenticator) => $authenticator->factor === RecoveryCodes::KEY && ! $this->codeCouldFinish($requirement, $verifications, $authenticator, $purpose))
            ->values();
    }

    /**
     * Whether spending a recovery code could finish the attempt. A code
     * stands in for a lost possession factor, so what's left must not need
     * another one, or it would be spent and the user still stuck. What's
     * left is what the page could still ask for (askable()), as it would
     * prove it: a link whose sign ins are never fresh finishes nothing
     * fresh. A requirement that refuses codes can't be finished by one at
     * all.
     *
     * @param  list<Verification>  $verifications
     */
    protected function codeCouldFinish(Requirement $requirement, array $verifications, Authenticator $set, ?Purpose $purpose): bool
    {
        $rest = array_filter($this->askable($purpose), fn (Verification $other) => ! in_array(Category::Possession, $other->categories, true));

        return $requirement->acceptsRecoveryCodes && $requirement->isMetBy([...$verifications, Verification::of($set), ...$rest]);
    }

    /**
     * The keyring as it would be without the given authenticators.
     */
    public function without(Authenticator ...$authenticators): static
    {
        $ids = array_map(fn (Authenticator $authenticator) => $authenticator->id, $authenticators);

        $keyring = clone $this;
        $keyring->authenticators = $this->all()->reject(fn (Authenticator $other) => in_array($other->id, $ids, true))->values();
        $keyring->stored = $this->stored()->reject(fn (Authenticator $other) => in_array($other->id, $ids, true))->values();

        return $keyring;
    }

    /**
     * The keyring as it would be without the password. without() goes by
     * ID, and the password has none, nor does an email sign-in's code.
     *
     * @internal
     */
    public function withoutPassword(): static
    {
        return $this->only(fn (Authenticator $other) => $other->factor !== Password::KEY);
    }

    /**
     * Whether any authenticator can start a login on its own. Not an
     * account at an identity provider the app no longer has.
     */
    public function canSignIn(): bool
    {
        return $this->all()->contains($this->startsSignIn(...));
    }

    /**
     * Whether the account has anything to sign in with, also where that
     * doesn't work just now, or nobody can say without asking: an account
     * at a provider that can't be built, for a missing secret say, or that
     * only might be the one it's at (SingleSignOn::mayHaveProvider()). Only
     * for what the account counts on (counted()). Nobody signs in or
     * confirms with such a one, and it's no way in to fall back on.
     */
    protected function hasWayIn(): bool
    {
        return $this->all()->contains($this->isWayIn(...));
    }

    protected function isWayIn(Authenticator $authenticator): bool
    {
        $factor = $authenticator->factor();

        return $this->startsSignIn($authenticator) || ($factor instanceof SingleSignOn && $factor->mayHaveProvider($authenticator));
    }

    protected function startsSignIn(Authenticator $authenticator): bool
    {
        $factor = $authenticator->factor();

        return $factor instanceof PrimaryFactor && $factor->startsLogin()
            && (! $factor instanceof SingleSignOn || $factor->hasProvider($authenticator));
    }

    public function refresh(): static
    {
        $this->authenticators = null;
        $this->stored = null;
        $this->change = false;

        return $this;
    }

    /**
     * @return Collection<int, Authenticator>
     */
    protected function load(): Collection
    {
        return $this->keyring->registered()
            ->flatMap(fn (Factor $factor) => $factor->authenticators($this->user, $this->stored()))
            ->each($this->datePassword(...))
            ->sortBy([
                fn (Authenticator $a, Authenticator $b) => $b->is_default <=> $a->is_default,
                fn (Authenticator $a, Authenticator $b) => $b->factor()->priority() <=> $a->factor()->priority(),
                fn (Authenticator $a, Authenticator $b) => $a->created_at <=> $b->created_at,
            ])
            ->values();
    }

    /**
     * Give the password the date it was set, where that's on record: one
     * set from a session without typing the one before it
     * (PasswordChanges::change()), until a reset proves the address. Any
     * other has none, and is established.
     */
    protected function datePassword(Authenticator $authenticator): void
    {
        if ($authenticator->isVirtual() && $authenticator->factor === Password::KEY) {
            $authenticator->created_at = $this->signInChange()?->password_set_at;
        }
    }
}
