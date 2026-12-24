<?php

declare(strict_types=1);

namespace Keyring\Login;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;
use Keyring\Enums\Confirms;
use Keyring\Enums\Purpose;
use Keyring\Exceptions\AttemptExpired;
use Keyring\Facades\Keyring;
use Keyring\Models\Authenticator;
use Keyring\Models\Device;
use Keyring\Risk\Risk;
use Keyring\Support\Duration;
use Keyring\UserKeyring;

/**
 * A half-finished verification: a login waiting for a second factor, or a
 * step-up confirmation.
 *
 * Stored encrypted in the session as plain JSON (never serialize()).
 * Serialised anyway, as a queued listener's event is, it's that same plain
 * data: the user and keyring it looked up are left out and looked up again
 * when they're next asked for, so their password hash and remember token
 * never reach the queue.
 */
final class Attempt
{
    /** Whether the verifications so far meet the requirement, and for a confirm that it's the owner, show that. */
    public bool $complete {
        get => $this->requirement !== null && ($this->confirms === null
            ? $this->requirement->isMetBy($this->verifications)
            : new Confirming($this->keyring())->isMet($this->requirement, $this->verifications, $this->confirms));
    }

    public bool $expired {
        get => $this->expiresAt < now()->getTimestamp();
    }

    private (Authenticatable&Model)|null $resolvedUser = null;

    private ?UserKeyring $resolvedKeyring = null;

    /** Whether the user asked not to be asked again on this device. */
    public bool $trustDevice = false;

    /**
     * How many of the verifications it started with: what the session had
     * proved before, for a step-up that builds on it. The rest were proved
     * during the attempt (added()).
     */
    public private(set) int $carried = 0;

    /** The known device this attempt comes from, null for a new device. */
    public private(set) ?string $deviceId = null;

    public private(set) bool $deviceResolved = false;

    /** What the risk signals found, once assessed. */
    public ?Risk $risk = null;

    /** Whether risk asked for an extra factor. */
    public bool $stepUp = false;

    /** Whether a code ran out of guesses, so the user has to start again. */
    public bool $exhausted = false;

    /**
     * What a confirm that it's the owner is for, which only what the
     * account counts on can answer. Null for a sign in, and for a step-up
     * to a level.
     *
     * @internal
     */
    public ?Confirms $confirms = null;

    /**
     * @param  list<Verification>  $verifications
     * @param  array<string, array<string, mixed>>  $state
     * @param  array<string, string>  $presented
     */
    public function __construct(
        public readonly string $id,
        public readonly Purpose $purpose,
        public readonly string $guard,
        public readonly int|string $userId,
        public readonly int $expiresAt,
        public readonly bool $remember = false,
        public private(set) array $verifications = [],
        public ?Requirement $requirement = null,
        public private(set) array $state = [],
        public private(set) array $presented = [],
    ) {}

    /**
     * @param  list<Verification>  $verifications  what the user has already proved, for step-up
     */
    public static function start(
        Purpose $purpose,
        Authenticatable&Model $user,
        bool $remember = false,
        ?Requirement $requirement = null,
        array $verifications = [],
    ): self {
        $attempt = new self(
            id: Str::random(40),
            purpose: $purpose,
            guard: config('keyring.guard'),
            userId: $user->getAuthIdentifier(),
            expiresAt: Duration::fromNow(config('keyring.pending_logins.keep_for'))->getTimestamp(),
            remember: $remember,
            verifications: $verifications,
            requirement: $requirement,
        );

        $attempt->resolvedUser = $user;
        $attempt->carried = count($verifications);

        return $attempt;
    }

    /**
     * The verifications proved during the attempt, without what it started
     * with.
     *
     * @return list<Verification>
     */
    public function added(): array
    {
        return array_slice($this->verifications, $this->carried);
    }

    public function user(): Authenticatable&Model
    {
        if ($this->resolvedUser === null) {
            $user = Keyring::provider($this->guard)->retrieveById($this->userId);

            $this->resolvedUser = $user instanceof Model ? $user : throw new AttemptExpired;
        }

        return $this->resolvedUser;
    }

    /**
     * Whether every authenticator this attempt has proved is still on the
     * account, confirmed. One taken off since (a stolen key, a method an
     * undone email change removed), or no longer confirmed, stops counting
     * in a signed-in session, and counts for nothing in a sign in that
     * hasn't finished either, as the Rust and Go ports read it.
     */
    public function keepsItsAuthenticators(): bool
    {
        $ids = array_values(array_unique(array_filter(array_column($this->verifications, 'authenticator'))));

        return $ids === []
            || Keyring::authenticatorModel()::query()->ownedBy($this->user())->confirmed()->whereKey($ids)->count() === count($ids);
    }

    public function resolveDevice(?string $deviceId): void
    {
        $this->deviceId = $deviceId;
        $this->deviceResolved = true;
    }

    /**
     * The device this attempt comes from, if it's been seen before.
     */
    public function device(): ?Device
    {
        return $this->deviceId === null ? null : Keyring::deviceModel()::find($this->deviceId);
    }

    public function isNewDevice(): bool
    {
        return $this->deviceResolved && $this->deviceId === null;
    }

    public function keyring(): UserKeyring
    {
        return $this->resolvedKeyring ??= Keyring::for($this->user());
    }

    /**
     * Use the user and their keyring that have been loaded already.
     *
     * @internal
     */
    public function with(UserKeyring $keyring): self
    {
        $this->resolvedUser = $keyring->user;
        $this->resolvedKeyring = $keyring;

        return $this;
    }

    public function record(Verification $verification): void
    {
        $this->verifications[] = $verification;

        unset($this->state[$verification->factor], $this->presented[$verification->factor]);
    }

    /**
     * Authenticators that would bring this attempt closer to complete.
     *
     * @return Collection<int, Authenticator>
     */
    public function options(): Collection
    {
        return $this->requirement === null
            ? new Collection
            : ($this->confirms === null
                ? $this->keyring()->usefulFor($this->requirement, $this->verifications, $this->purpose)
                : new Confirming($this->keyring())->options($this->requirement, $this->verifications, $this->confirms));
    }

    /**
     * Factor specific state, like WebAuthn options. Nothing that has to be
     * used once or counted belongs here on its own: where the browser holds
     * the session, an earlier copy of it brings the state back.
     */
    public function state(string $factor, ?string $key = null, mixed $default = null): mixed
    {
        $state = $this->state[$factor] ?? [];

        return $key === null ? $state : ($state[$key] ?? $default);
    }

    public function put(string $factor, string $key, mixed $value): void
    {
        $this->state[$factor][$key] = $value;
    }

    public function forget(string $factor, ?string $key = null): void
    {
        if ($key === null) {
            unset($this->state[$factor]);
        } else {
            unset($this->state[$factor][$key]);
        }
    }

    /**
     * Remember which authenticator the challenge page showed for a factor.
     */
    public function present(Authenticator $authenticator): void
    {
        $this->presented[$authenticator->factor] = $authenticator->id;
    }

    public function presented(string $factor): ?string
    {
        return $this->presented[$factor] ?? null;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'purpose' => $this->purpose->value,
            'guard' => $this->guard,
            'user_id' => $this->userId,
            'expires_at' => $this->expiresAt,
            'remember' => $this->remember,
            'verifications' => array_map(fn (Verification $verification) => $verification->toArray(), $this->verifications),
            'requirement' => $this->requirement?->toArray(),
            'state' => $this->state,
            'presented' => $this->presented,
            'device' => ['id' => $this->deviceId, 'resolved' => $this->deviceResolved, 'trust' => $this->trustDevice],
            'risk' => $this->risk?->toArray(),
            'step_up' => $this->stepUp,
            'exhausted' => $this->exhausted,
            'carried' => $this->carried,
            ...$this->confirms === null ? [] : ['confirms' => $this->confirms->value],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        return $this->toArray();
    }

    /**
     * @param  array<string, mixed>  $data
     */
    public function __unserialize(array $data): void
    {
        // Queued by 0.2 or earlier, it's the object's own properties, with
        // the user it had looked up. Only the non-private ones are taken,
        // so user() looks the user up again, and one added since keeps its
        // default.
        $attempt = array_key_exists('user_id', $data) ? self::fromArray($data) : (object) $data;

        foreach (new \ReflectionClass(self::class)->getProperties() as $property) {
            if (! $property->isStatic() && ! $property->isVirtual() && ! $property->isPrivate() && property_exists($attempt, $property->name)) {
                $this->{$property->name} = $attempt->{$property->name};
            }
        }
    }

    /**
     * @param  array<string, mixed>  $data
     */
    public static function fromArray(array $data): self
    {
        $attempt = new self(
            id: $data['id'],
            purpose: Purpose::from($data['purpose']),
            guard: $data['guard'],
            userId: $data['user_id'],
            expiresAt: $data['expires_at'],
            remember: $data['remember'],
            verifications: array_map(Verification::fromArray(...), array_values($data['verifications'])),
            requirement: $data['requirement'] === null ? null : Requirement::fromArray($data['requirement']),
            state: $data['state'],
            presented: $data['presented'],
        );

        $attempt->deviceId = $data['device']['id'] ?? null;
        $attempt->deviceResolved = $data['device']['resolved'] ?? false;
        $attempt->trustDevice = $data['device']['trust'] ?? false;
        $attempt->risk = isset($data['risk']) ? Risk::fromArray($data['risk']) : null;
        $attempt->stepUp = $data['step_up'] ?? false;
        $attempt->exhausted = $data['exhausted'] ?? false;
        $attempt->carried = $data['carried'] ?? 0;
        $attempt->confirms = isset($data['confirms']) ? Confirms::from($data['confirms']) : null;

        return $attempt;
    }
}
