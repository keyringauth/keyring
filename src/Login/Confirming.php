<?php

declare(strict_types=1);

namespace Keyring\Login;

use Illuminate\Support\Collection;
use Keyring\Enums\Category;
use Keyring\Enums\Confirms;
use Keyring\Enums\Purpose;
use Keyring\Models\Authenticator;
use Keyring\UserKeyring;

/**
 * Whether a user confirmed that it's their account, and what would.
 *
 * Only what the account counts on (UserKeyring::counted()) can say so, and
 * as much of that as signing in takes, with a second factor if there is
 * one. Where nothing of it can, nobody confirms: what's new may be
 * somebody else's. It never asks for one method in particular, such as a
 * key that says it stays on its device, unless the policy does: whoever
 * added that last might be the only one who has it.
 *
 * To add or change anything, it also takes something the user has from an
 * account with anything of the kind, however new that is. Otherwise a copy
 * of a session and one phished password could, for as long as the owner's
 * second factor doesn't count.
 *
 * Not to take away what's new, or to sign others out: an owner has to be
 * able to, and may not have what's asked for then. Any sign in of theirs
 * will do, also with a provider that never says when they signed in there.
 *
 * @internal
 */
final readonly class Confirming
{
    public function __construct(
        private UserKeyring $keyring,
    ) {}

    /**
     * What it takes of what the account counts on. A recovery code stands
     * in for a lost factor beside another, and isn't offered as the whole
     * of it.
     *
     * @param  Requirement  $policy  what signing in asks of the user, as far as they can
     * @param  bool  $recently  whether it has to say when they proved it, which some providers never do
     * @param  Requirement|null  $also  asked as well, such as a level's
     */
    public function requirement(Requirement $policy, bool $recently = true, ?Requirement $also = null): Requirement
    {
        $counted = $this->keyring->counted();
        $owners = $recently ? $counted->freshlyProvable() : $counted;

        // Together they must still be something the account can prove, or
        // it could never add anything again.
        $requirement = $owners->reachable($policy->atLeast($owners->reachable(Requirement::aal2())));

        if ($owners->possessions()->isNotEmpty()) {
            $requirement = $requirement->atLeast(Requirement::aal1()->including(Category::Possession));
        }

        if ($also !== null) {
            $requirement = $requirement->atLeast($also);
        }

        if ($recently) {
            $requirement = $requirement->freshlyProved();
        }

        return $requirement->factors < 2 ? $requirement->withoutRecoveryCodes() : $requirement;
    }

    /**
     * Whether what they proved is enough of what the account counts on. A
     * code of a new set of recovery codes only counts beside another
     * factor: the set may have been made from a copy of the session.
     *
     * @param  list<Verification>  $proved
     */
    public function isMet(Requirement $requirement, array $proved, Confirms $for): bool
    {
        return $requirement->isMetBy($this->counting($requirement, $proved))
            && ($for !== Confirms::Change || $this->hasShownPossession($proved));
    }

    /**
     * What would bring them closer to that, in the order to offer it.
     *
     * @param  list<Verification>  $proved
     * @return Collection<int, Authenticator>
     */
    public function options(Requirement $requirement, array $proved, Confirms $for): Collection
    {
        $counting = $this->counting($requirement, $proved);

        return match (true) {
            ! $this->isPossible($requirement) || $this->isMet($requirement, $proved, $for) => new Collection,
            ! $requirement->isMetBy($counting) => $this->keyring->counted()->usefulFor($requirement, $counting, Purpose::Confirm),
            default => $this->keyring->possessions()->filter($this->canAnswer(...))->values(),
        };
    }

    /**
     * Whether the confirm page could get them there, with all they have.
     */
    public function isPossible(Requirement $requirement): bool
    {
        $counted = $this->keyring->counted();

        return ($requirement->acceptsRecoveryCodes ? $counted : $counted->withoutFallbacks())->canConfirm($requirement);
    }

    /**
     * @param  list<Verification>  $proved
     * @return list<Verification>
     */
    private function counting(Requirement $requirement, array $proved): array
    {
        $counted = $this->keyring->counted();

        return ($requirement->acceptsRecoveryCodes ? $counted : $counted->withoutNewRecoveryCodes())->verificationsOf($proved);
    }

    /**
     * Whether they proved something they have, where the account has that.
     * With one it counts on, the requirement already asks for it. One the
     * confirm page can't ask for isn't waited for.
     *
     * @param  list<Verification>  $proved
     */
    private function hasShownPossession(array $proved): bool
    {
        $possessions = $this->keyring->possessions()->filter($this->canAnswer(...));

        return $possessions->isEmpty()
            || $this->keyring->counted()->possessions()->isNotEmpty()
            || array_any($proved, fn (Verification $verification) => $possessions->contains($verification->isOf(...)));
    }

    private function canAnswer(Authenticator $authenticator): bool
    {
        return $this->keyring->answers($authenticator, Purpose::Confirm);
    }
}
