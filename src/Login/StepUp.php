<?php

declare(strict_types=1);

namespace Keyring\Login;

use DateTimeInterface;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use InvalidArgumentException;
use Keyring\Contracts\Responses\ConfirmationRequiredResponse;
use Keyring\Contracts\Responses\EnrollmentRequiredResponse;
use Keyring\Devices\DeviceManager;
use Keyring\Enums\Assurance;
use Keyring\Enums\Confirms;
use Keyring\Enums\Purpose;
use Keyring\Exceptions\UnregisteredFactor;
use Keyring\Http\Responses\ChoosesFormat;
use Keyring\Impersonation\Impersonation;
use Keyring\KeyringManager;
use Keyring\Sessions\SessionAssurance;
use Keyring\UserKeyring;
use Symfony\Component\HttpFoundation\Response;

/**
 * Sends a signed-in user to prove something again before continuing.
 */
class StepUp
{
    use ChoosesFormat;

    /**
     * How many seconds ahead of this server's clock unlessMet() takes a
     * moment to be, as one another server stored a little ahead of it.
     */
    public const int CLOCK_LEEWAY = 5;

    public function __construct(
        protected AttemptStore $attempts,
        protected SessionAssurance $assurance,
        protected KeyringManager $keyring,
        protected DeviceManager $devices,
        protected Detours $detours,
    ) {}

    /**
     * Ask for step-up from a controller, when the session hasn't reached a
     * level, or the user hasn't verified at or after a moment, or both.
     * Null means the request may carry on. Otherwise it's the answer the
     * keyring and keyring.fresh middleware give: the confirm page, or
     * enrolling first for a user who can't reach what's asked.
     *
     * Freshness asks what keyring.fresh does, what the account counts on,
     * verified at or after $since. With a level as well,
     * both are asked for in one confirm, or in turn when the account can't
     * freshly prove the level (unlessFresh()). Give $since as a fixed
     * moment: once the user confirms, any moment before the confirm is
     * met, so the check can't send them round again. Each factor is stamped when it's proved,
     * so a confirm in two steps only meets moments up to its first step. A
     * moment that moves on with every request can send them round forever.
     *
     * @throws AuthenticationException when nobody is signed in to Keyring's guard
     * @throws InvalidArgumentException when nothing is asked, the level is
     *                                  none, or $since is further in the
     *                                  future than CLOCK_LEEWAY
     */
    public function unlessMet(Request $request, ?Assurance $level = null, ?DateTimeInterface $since = null): ?Response
    {
        $asked = $this->asked($level, $since);

        return $asked instanceof Assurance
            ? $this->unlessReached($request, $asked, Requirement::for($asked))
            : $this->unlessFresh($request, $asked, $level);
    }

    /**
     * Whether unlessMet() would let the request carry on, asked without
     * starting a confirm, saving the page to come back to, or sending the
     * user to enroll. For a request that must not show anything, such as an
     * OpenID Connect prompt=none, which answers login_required instead.
     *
     * @throws AuthenticationException when nobody is signed in to Keyring's guard
     * @throws InvalidArgumentException as unlessMet() does
     */
    public function meets(Request $request, ?Assurance $level = null, ?DateTimeInterface $since = null): bool
    {
        $asked = $this->asked($level, $since);

        // Throws for a guest, as unlessReached() does.
        $keyring = $this->keyring->for($this->keyring->user());

        if (! $this->checksEvery($keyring->user, $keyring)) {
            return false;
        }

        if ($asked instanceof Assurance) {
            return $this->reached($asked, Requirement::for($asked));
        }

        $requirement = $this->toChange($request, $keyring, $level);

        return $this->verifiedSince($asked, $requirement, $level, $keyring)
            || ($level !== null && $this->inTurn($requirement, $keyring) && $this->reached($level, Requirement::for($level)) && $this->verifiedSince($asked, $this->toChange($request, $keyring), null, $keyring));
    }

    /**
     * The keyring middleware's decision: the session must have reached the
     * level, and what still counts toward it must meet the requirement.
     * What's missing is asked for, building on what still counts. With
     * $counted, only what the account counts on meets it (Confirms::Level).
     *
     * @internal
     */
    public function unlessReached(Request $request, Assurance $level, Requirement $requirement, bool $counted = false): ?Response
    {
        // Throws for a guest. Their session can still hold what the last user
        // proved, when the guard can no longer load that user, say because
        // the account was deleted.
        $keyring = $this->keyring->for($this->keyring->user());
        $confirms = $counted ? Confirms::Level : null;

        if (! $this->checksEvery($keyring->user, $keyring)) {
            return $this->require($request, $requirement, confirms: $confirms, keyring: $keyring);
        }

        $reached = $confirms === null
            ? $this->reached($level, $requirement)
            : $this->assurance->level()->atLeast($level) && new Confirming($keyring)->isMet($requirement, $this->assurance->countingToward($level), $confirms);

        if ($reached) {
            return null;
        }

        return $this->require($request, $requirement, $this->assurance->countingToward($level), $confirms, $keyring);
    }

    /**
     * The keyring.fresh middleware's decision: what freshRequirement() asks,
     * verified at or after the timestamp. With a level, the session must
     * have reached it too, and a confirm asks for both at once. It asks
     * afresh rather than building on what was proved before.
     *
     * When a confirm can't give both at once, the two are asked in turn
     * (inTurn()): the level first, building on what still counts toward
     * it, then the fresh verification alone. A user with a link whose sign
     * ins are never fresh and an authenticator app, and no password, can't
     * freshly prove AAL2, but reaches it with a round trip and the app, and
     * the app is then fresh. Nor can what the account counts on prove a
     * level that takes something new beside it.
     *
     * @internal
     */
    public function unlessFresh(Request $request, int $since, ?Assurance $level = null): ?Response
    {
        $keyring = $this->keyring->for($this->keyring->user());
        $requirement = $this->toChange($request, $keyring, $level);

        if ($this->checksEvery($keyring->user, $keyring) && $this->verifiedSince($since, $requirement, $level, $keyring)) {
            return null;
        }

        if ($level !== null && $this->inTurn($requirement, $keyring)) {
            return $this->unlessReached($request, $level, Requirement::for($level))
                ?? $this->unlessFresh($request, $since);
        }

        return $this->require($request, $requirement, confirms: Confirms::Change, keyring: $keyring);
    }

    /**
     * The keyring.owner middleware's decision: what the account counts on,
     * verified at or after the timestamp, as Confirming has it for taking
     * something away. Any sign in with it will do, also through an identity
     * provider that never says when: coming back from it since then counts.
     * Where nothing it counts on can say when, that's what's asked for.
     *
     * An authenticator of a factor that isn't registered stands in nobody's
     * way here: it can't count, and the owner has to be able to end what
     * somebody else may have.
     *
     * @internal
     */
    public function unlessOwner(Request $request, int $since): ?Response
    {
        $keyring = $this->keyring->for($this->keyring->user());
        $confirming = new Confirming($keyring);
        $policy = $this->policyFor($request, $keyring);
        $recently = $confirming->requirement($policy);
        $ever = $confirming->requirement($policy, recently: false);
        $proved = $this->assurance->provedOrCameBackSince($since);

        if ($confirming->isMet($recently, $proved, Confirms::TakeAway) || $confirming->isMet($ever, $proved, Confirms::TakeAway)) {
            return null;
        }

        return $this->require($request, $confirming->isPossible($recently) ? $recently : $ever, confirms: Confirms::TakeAway, keyring: $keyring);
    }

    /**
     * Whether this application knows every factor the user has a confirmed
     * authenticator of: an unknown factor fails closed so step-up doesn't
     * let the request through on a weakened requirement, matching Rust and Go.
     */
    protected function checksEvery(Authenticatable&Model $user, ?UserKeyring $keyring = null): bool
    {
        if (($unregistered = ($keyring ?? $this->keyring->for($user))->unregistered()) === []) {
            return true;
        }

        report(UnregisteredFactor::for($user, $unregistered));

        return false;
    }

    /**
     * @param  list<Verification>  $proved  what still counts from this session, to build on
     *                                      (raising assurance), or nothing to ask afresh
     * @param  Confirms|null  $confirms  what a confirm that it's the owner is for, or null to raise assurance
     * @param  UserKeyring|null  $keyring  the signed-in user's, when it's been loaded already
     */
    public function require(Request $request, Requirement $requirement, array $proved = [], ?Confirms $confirms = null, ?UserKeyring $keyring = null): Response
    {
        // Whoever is impersonating the user can't prove anything as them.
        if (app(Impersonation::class)->active($request)) {
            return app(Impersonation::class)->refuse($request);
        }

        $keyring ??= $this->keyring->for($this->keyring->user());

        // Where nothing the account counts on can confirm, a confirm would
        // be a dead end, and so would enrolling: that takes one as well.
        // Except for someone who can't reach a level with all they have.
        if ($confirms !== null && ! new Confirming($keyring)->isPossible($requirement, $confirms, $proved) && ($confirms !== Confirms::Level || $keyring->canConfirm($requirement, $proved))) {
            return $this->cannotConfirm($request);
        }

        // Without the sign-in methods to meet it on the confirm page,
        // building on what's proved, confirming can't help: the user would
        // prove what they can and be stuck, or go round in a loop.
        if (($confirms === null || $confirms === Confirms::Level) && ! $keyring->canConfirm($requirement, $proved)) {
            return $this->enrollFirst($request, requirement: $requirement);
        }

        $this->begin($request, $requirement, $proved, $confirms);

        return $this->keyring->response(ConfirmationRequiredResponse::class)->toResponse($request);
    }

    /**
     * Refuse someone whom nothing their account counts on can confirm: all
     * of it is new, or at a provider that never says when they signed in.
     *
     * @internal
     */
    public function cannotConfirm(Request $request): Response
    {
        $message = (string) $this->keyring->statusMessage('cannot-confirm');

        return $this->wantsJson($request)
            ? new JsonResponse(['status' => 'cannot-confirm', 'message' => $message], 403)
            : abort(403, $message);
    }

    /**
     * Send a user who hasn't set up what's needed to keyring.enrollment_url,
     * or answer 403 when there isn't one. Where they were going is saved,
     * for the enrollment to hand back as "continue" once the account can
     * meet $requirement.
     *
     * @param  string|null  $continue  where to carry on to instead of this
     *                                 page, for one of Keyring's own pages
     *                                 that was there on another's behalf
     * @param  Requirement|null  $requirement  what the account couldn't meet;
     *                                         without one, the first sign-in
     *                                         method added hands it back
     */
    public function enrollFirst(Request $request, ?string $continue = null, ?Requirement $requirement = null): Response
    {
        $this->detours->remember($request, Detours::ENROLLMENT, $continue, $requirement);

        return $this->keyring->response(EnrollmentRequiredResponse::class)->toResponse($request);
    }

    /**
     * Start a confirm attempt, or carry on with the one in progress when it's
     * for the same requirement, so a page that asks again halfway through
     * doesn't lose what the user already proved.
     *
     * @param  list<Verification>  $proved
     */
    public function begin(Request $request, Requirement $requirement, array $proved = [], ?Confirms $confirms = null): Attempt
    {
        $current = $this->attempts->current(Purpose::Confirm);

        if ($current?->requirement?->toArray() === $requirement->toArray() && $current->confirms === $confirms) {
            return $current;
        }

        return $this->attempts->start(
            Purpose::Confirm,
            $this->keyring->user(),
            requirement: $requirement,
            verifications: $proved,
            confirms: $confirms,
        );
    }

    /**
     * What a fresh verification asks of the signed-in user: as much of what
     * their account counts on as signing in would ask of them, with a
     * second factor if there is one, and something they have whenever
     * there's anything of the kind (Confirming::requirement()). Only what
     * can be proved recently counts (Requirement::freshlyProved()): not a
     * link at an identity provider whose sign ins are never fresh. And only
     * proofs of what the account counts on meet it.
     *
     * With a level, it asks for that level's requirement as well, and takes
     * a recovery code beside another factor as the level alone would.
     */
    public function freshRequirement(Request $request, ?Assurance $level = null): Requirement
    {
        return $this->toChange($request, $this->keyring->for($this->keyring->user()), $level);
    }

    protected function toChange(Request $request, UserKeyring $keyring, ?Assurance $level = null): Requirement
    {
        return new Confirming($keyring)->requirement($this->policyFor($request, $keyring), also: $level === null ? null : Requirement::for($level));
    }

    /**
     * What signing in would ask of the user, as far as they can. The policy
     * is asked twice: about this browser as a sign in would find it, and
     * about one nothing is known of. The stricter answer stands, so a
     * policy that asks more of a new device is heard here, and one that
     * asks less of a trusted device gets no discount.
     */
    protected function policyFor(Request $request, UserKeyring $keyring): Requirement
    {
        $user = $keyring->user;
        $here = Attempt::start(Purpose::Login, $user)->with($keyring);
        $here->resolveDevice($this->devices->find($request, $user)?->id);

        return $this->keyring->requirementFor($user, $here, reachable: true)
            ->atLeast($this->keyring->requirementFor($user, Attempt::start(Purpose::Login, $user)->with($keyring), reachable: true));
    }

    /**
     * What unlessMet() and meets() are asked: a level alone, or the moment
     * to have verified since, as a timestamp no later than now. Both refuse
     * the same arguments here.
     *
     * @throws InvalidArgumentException
     */
    protected function asked(?Assurance $level, ?DateTimeInterface $since): Assurance|int
    {
        if ($level === Assurance::None) {
            throw new InvalidArgumentException('Ask for a level of at least AAL1.');
        }

        if ($level === null && $since === null) {
            throw new InvalidArgumentException('Ask for a level, a verification since a moment, or both.');
        }

        $now = now()->getTimestamp();

        // Nothing verified later could reach a moment that hasn't come yet,
        // until it does, so the user would confirm and be asked again. A
        // moment just ahead is another server's clock, and is taken as now.
        if ($since !== null && $since->getTimestamp() > $now + static::CLOCK_LEEWAY) {
            throw new InvalidArgumentException('A verification can\'t be asked for since a moment in the future.');
        }

        return $since === null ? $level : min($since->getTimestamp(), $now);
    }

    /**
     * Whether a level and a fresh verification are asked in turn: a confirm
     * can't give their requirement together (freshRequirement() with the
     * level), since the account can't freshly prove the level.
     */
    protected function inTurn(Requirement $requirement, UserKeyring $keyring): bool
    {
        return ! new Confirming($keyring)->isPossible($requirement);
    }

    /**
     * Whether the session has reached the level, and what still counts
     * toward it meets the requirement.
     */
    protected function reached(Assurance $level, Requirement $requirement): bool
    {
        return $this->assurance->level()->atLeast($level) && $requirement->isMetBy($this->assurance->countingToward($level));
    }

    /**
     * Whether the user proved what the requirement asks at or after the
     * timestamp, by when they really proved it, with what the account
     * counts on (Confirming).
     * With a level, the session must have reached it too.
     */
    protected function verifiedSince(int $since, Requirement $requirement, ?Assurance $level, UserKeyring $keyring): bool
    {
        if ($level !== null && ! $this->reached($level, Requirement::for($level))) {
            return false;
        }

        return new Confirming($keyring)->isMet($requirement, $this->assurance->provedSince($since), Confirms::Change);
    }
}
