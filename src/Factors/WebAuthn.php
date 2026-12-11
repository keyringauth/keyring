<?php

declare(strict_types=1);

namespace Keyring\Factors;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;
use Keyring\Contracts\DiscoverableFactor;
use Keyring\Contracts\Enrollable;
use Keyring\Contracts\PrimaryFactor;
use Keyring\Enrollment\Enrollment;
use Keyring\Enrollment\EnrollmentStore;
use Keyring\Enums\Category;
use Keyring\Enums\RefusalReason;
use Keyring\Events\CloneSuspected;
use Keyring\Exceptions\Refused;
use Keyring\Facades\Keyring;
use Keyring\Login\Attempt;
use Keyring\Login\Verification;
use Keyring\Models\Authenticator;
use Keyring\Support\Duration;
use Keyring\Support\Input;
use Keyring\WebAuthn\Ceremonies;
use Keyring\WebAuthn\Profile;
use Keyring\WebAuthn\SpentChallenges;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\Exception\CounterException;
use Webauthn\PublicKeyCredentialDescriptor;

/**
 * Passkeys and security keys: one driver, two profiles.
 *
 *     WebAuthn::passkeys()        // discoverable, user verified, can sign in alone
 *     WebAuthn::securityKeys()    // a second factor, user verification when the key does it
 *
 * Phishing resistant, because the browser binds every response to the origin.
 * Inherence is only counted when the authenticator verified the user this time.
 */
class WebAuthn extends Factor implements DiscoverableFactor, Enrollable, PrimaryFactor
{
    protected const string LOGIN_OPTIONS = 'keyring.webauthn.login';

    final public function __construct(
        protected Profile $profile,
    ) {}

    public static function passkeys(): static
    {
        return new static(Profile::passkeys());
    }

    public static function securityKeys(): static
    {
        return new static(Profile::securityKeys());
    }

    /**
     * Register the same profile under another key, e.g. for a second kind of key.
     */
    #[\NoDiscard]
    public function as(string $key): static
    {
        return clone ($this, ['profile' => $this->profile->as($key)]);
    }

    #[\NoDiscard]
    public function requireUserVerification(bool $required = true): static
    {
        return clone ($this, ['profile' => $this->profile->requireUserVerification($required)]);
    }

    /**
     * Only enroll keys whose attestation chains to a root the app trusts.
     */
    #[\NoDiscard]
    public function requireAttestation(bool $required = true): static
    {
        return clone ($this, ['profile' => $this->profile->requireAttestation($required)]);
    }

    /**
     * Only enroll these models, by AAGUID. It needs requireAttestation() too.
     *
     * @param  list<string>  $aaguids
     */
    #[\NoDiscard]
    public function allowOnly(array $aaguids): static
    {
        return clone ($this, ['profile' => $this->profile->allowOnly($aaguids)]);
    }

    public function key(): string
    {
        return $this->profile->key;
    }

    public function categories(Authenticator $authenticator): array
    {
        return $this->categoriesFor($this->profile->requiresUserVerification() || $authenticator->meta('user_verified'));
    }

    public function phishingResistant(Authenticator $authenticator): bool
    {
        return true;
    }

    /**
     * A passkey that syncs (iCloud Keychain, Google Password Manager...) can
     * leave the device, so it isn't. Unknown counts as synced.
     */
    public function deviceBound(Authenticator $authenticator): bool
    {
        return $authenticator->meta('backup_eligible') === false;
    }

    /**
     * A key added while this factor asked for attestation, whose maker's
     * certificate chained to a root the app trusts. Without that, "can't
     * leave its device" is only the key's word for it. A key added before
     * the factor asked, or one the factor has stopped asking about, isn't.
     *
     * The model list (allowOnly) says which keys may be added. It isn't
     * read again here: narrowing it leaves the keys already added as they
     * are, so an app can change what it hands out without locking out
     * everyone who holds the old model.
     */
    public function attested(Authenticator $authenticator): bool
    {
        return $this->profile->attestation && filled($authenticator->attestation);
    }

    public function priority(): int
    {
        return $this->profile->priority;
    }

    public function rules(): array
    {
        return ['credential' => ['required']];
    }

    public function identificationRules(): array
    {
        return [];
    }

    public function errorKey(): string
    {
        return 'credential';
    }

    /**
     * Options for a usernameless sign in (including conditional UI autofill).
     *
     * Kept in a bounded per-session window keyed by challenge so multiple open
     * login tabs, React StrictMode double-mounts, or an autofill prompt beside
     * an explicit click do not overwrite each other. Top-level "options" and
     * "expires_at" keep the newest entry for rolling upgrades.
     */
    public function loginOptions(Request $request): array
    {
        $options = $this->ceremonies()->requestOptions([], AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED);
        $browser = $this->ceremonies()->toBrowser($options);
        $kept = $this->ceremonies()->toJson($options);
        $now = now()->getTimestamp();
        $expiresAt = $now + $this->loginOptionsLifetime();
        $key = static::LOGIN_OPTIONS.'.'.$this->key();

        $challenges = $this->storedLoginOptions($request->session()->get($key), $now);
        $challenge = $browser['challenge'];

        unset($challenges[$challenge]);
        $challenges[$challenge] = ['options' => $kept, 'expires_at' => $expiresAt];
        $challenges = array_slice($challenges, -5, preserve_keys: true);

        $request->session()->put($key, [
            'options' => $kept,
            'expires_at' => $expiresAt,
            'challenges' => $challenges,
        ]);

        return $browser;
    }

    /**
     * Seconds a usernameless challenge can be answered for. The session
     * that holds it can last for days, and a challenge is only meant for
     * the prompt it was issued to. Never shorter than the browser is told
     * to wait, or a prompt still open would be answered too late.
     */
    protected function loginOptionsLifetime(): int
    {
        return max(
            Duration::seconds(config('keyring.webauthn.login_options_for')),
            (int) ceil(Duration::milliseconds(config('keyring.webauthn.timeout')) / 1000),
        );
    }

    /**
     * Take the usernameless challenge out of the session, if it's still
     * good. Only identify() may spend one, and trying spends it even when
     * no key matches.
     *
     * It's used up on the server as well, for the copies of the session
     * that still hold it, and before anyone is looked up: an answer from a
     * key nobody has does the same work as one from a key someone does.
     */
    protected function pullLoginOptions(Request $request): ?string
    {
        $key = static::LOGIN_OPTIONS.'.'.$this->key();
        $challenges = $this->storedLoginOptions($request->session()->get($key), now()->getTimestamp());

        if ($challenges === []) {
            $request->session()->forget($key);

            return null;
        }

        $incoming = $this->ceremonies()->credentialChallenge($this->credential($request));

        if ($incoming !== null) {
            if (! isset($challenges[$incoming])) {
                return null;
            }

            $entry = $challenges[$incoming];
            unset($challenges[$incoming]);
        } else {
            // A malformed credential with no readable challenge still spends
            // the newest pending challenge, preserving single-use semantics.
            $lastKey = array_key_last($challenges);
            $entry = $challenges[$lastKey];
            unset($challenges[$lastKey]);
        }

        if ($challenges === []) {
            $request->session()->forget($key);
        } else {
            $latest = end($challenges);
            $request->session()->put($key, [
                'options' => $latest['options'],
                'expires_at' => $latest['expires_at'],
                'challenges' => $challenges,
            ]);
        }

        return $this->once($entry['options'], $entry['expires_at']);
    }

    /**
     * Unexpired login options held by the session, keyed by base64url challenge
     * in insertion order. Reads both the bounded window format and the legacy
     * single-slot format.
     *
     * @return array<string, array{options: string, expires_at: int}>
     */
    protected function storedLoginOptions(mixed $stored, int $now): array
    {
        if (! is_array($stored)) {
            return [];
        }

        $entries = [];

        if (is_array($stored['challenges'] ?? null)) {
            foreach ($stored['challenges'] as $challenge => $entry) {
                if (
                    is_string($challenge)
                    && $challenge !== ''
                    && is_array($entry)
                    && is_string($entry['options'] ?? null)
                    && is_int($entry['expires_at'] ?? null)
                    && $entry['expires_at'] >= $now
                ) {
                    $entries[$challenge] = ['options' => $entry['options'], 'expires_at' => $entry['expires_at']];
                }
            }

            return $entries;
        }

        if (is_string($stored['options'] ?? null) && is_int($stored['expires_at'] ?? null) && $stored['expires_at'] >= $now) {
            $decoded = json_decode($stored['options'], true);
            $challenge = is_array($decoded) && is_string($decoded['challenge'] ?? null) ? $decoded['challenge'] : null;

            if ($challenge !== null && $challenge !== '') {
                $entries[$challenge] = ['options' => $stored['options'], 'expires_at' => $stored['expires_at']];
            }
        }

        return $entries;
    }

    /**
     * The options of a challenge that hasn't been answered before, and null
     * for one that has. Asking is what uses it up, so every answer to a
     * challenge after the first is refused, whether the first was right.
     */
    protected function once(string $options, int $expiresAt): ?string
    {
        // Asked for when a challenge is answered, not when the factor is
        // built: factors are registered while the app boots, before the
        // rate limiter's cache store may exist.
        return app(SpentChallenges::class)->spend($options, $expiresAt) ? $options : null;
    }

    public function identify(Request $request): ?Authenticator
    {
        $request->attributes->set(static::LOGIN_OPTIONS, $this->pullLoginOptions($request));

        $id = $this->profile->primary ? $this->ceremonies()->credentialId($this->credential($request)) : null;

        if ($id === null) {
            return null;
        }

        $authenticator = Keyring::authenticatorModel()::query()
            ->where('factor', $this->key())
            ->where('credential_id', $id)
            ->confirmed()
            ->first();

        return $authenticator?->authenticatable instanceof Authenticatable ? $authenticator : null;
    }

    public function challenge(Attempt $attempt, Authenticator $authenticator): array
    {
        $keys = $attempt->options()->where('factor', '===', $this->key())->values();

        ['browser' => $browser, 'kept' => $kept] = $this->requestOptionsFor($keys->isEmpty() ? [$authenticator] : $keys);

        $attempt->put($this->key(), 'options', $kept);

        return ['options' => $browser];
    }

    /**
     * A new challenge for one of these keys to sign: the options for the
     * browser, and as they're kept to check the answer against. Whoever
     * asks keeps them, scoped to what they're for, and verify() takes them
     * from an attempt's state.
     *
     * @param  iterable<Authenticator>  $authenticators
     * @return array{browser: array<string, mixed>, kept: string}
     */
    public function requestOptionsFor(iterable $authenticators): array
    {
        $options = $this->ceremonies()->requestOptions(
            array_values(collect($authenticators)->map($this->descriptor(...))->all()),
            $this->profile->userVerification,
        );

        return ['browser' => $this->ceremonies()->toBrowser($options), 'kept' => $this->ceremonies()->toJson($options)];
    }

    public function verify(Attempt $attempt, Authenticator $authenticator, Request $request): ?Verification
    {
        // This attempt's own challenge, or the one identify() took. Spent here,
        // so a failure can't be retried: taken out of the attempt, and used
        // up on the server before the answer is looked at.
        $options = $attempt->state($this->key(), 'options');
        $attempt->forget($this->key());

        $options = is_string($options)
            ? $this->once($options, $attempt->expiresAt)
            : $request->attributes->get(static::LOGIN_OPTIONS);

        $credential = $this->credential($request);

        // The browser may answer with any of the user's eligible keys for this
        // factor, not just the one shown — and never one that can't meet the
        // requirement (e.g. a synced passkey when device-bound is asked for).
        $id = $this->ceremonies()->credentialId($credential);
        $allowed = $attempt->requirement === null
            ? $attempt->keyring()->of($this->key())
            : $attempt->options()->where('factor', '===', $this->key())->values();
        $actual = $authenticator->credential_id === $id && ($attempt->requirement === null || $allowed->contains('id', '===', $authenticator->id))
            ? $authenticator
            : $allowed->firstWhere('credential_id', '===', $id);

        if (! is_string($options) || $actual === null) {
            return null;
        }

        $result = null;

        try {
            // Against the locked row, so parallel assertions can't both pass
            // one stored count and a slower write can't lower it.
            $this->consume($actual, function (Authenticator $locked) use (&$result, $credential, $options) {
                $record = $this->ceremonies()->record($locked->public_key);

                // Without a record there's nothing to check a signature against.
                $result = $record === null ? null : $this->ceremonies()->assert($credential, $options, $record);

                if ($result === null) {
                    return false;
                }

                // Whether the key may sync, and whether it has been backed up
                // yet, are reported again on every sign in.
                $locked->withMeta('backup_eligible', $result['backupEligible'])->withMeta('backed_up', $result['backedUp'])->forceFill([
                    'public_key' => $this->ceremonies()->toJson($result['record']),
                    'sign_count' => $result['record']->counter,
                ]);

                return true;
            });
        } catch (CounterException) {
            CloneSuspected::dispatch($actual);
        }

        if ($result === null) {
            return null;
        }

        return $this->verified(
            $actual,
            categories: $this->categoriesFor($result['userVerified']),
            deviceBound: ! $result['backupEligible'],
        );
    }

    public function beginEnrollment(Authenticatable&Model $user, Request $request): Enrollment
    {
        // Every key the user has, unconfirmed ones too, so the browser
        // doesn't make a second one on the same authenticator: the rows with
        // a public key, which only a key has, whatever factor it's under. A
        // single sign-on link has a credential ID too, but no public key.
        $exclude = Keyring::authenticatorModel()::query()
            ->ownedBy($user)
            ->whereNotNull('public_key')
            ->whereNotNull('credential_id')
            ->get()
            ->map($this->descriptor(...))
            ->all();

        $options = $this->ceremonies()->creationOptions($user, $this->profile, array_values($exclude));

        return Enrollment::make($this->key(), [
            'options' => $this->ceremonies()->toBrowser($options),
        ], [
            'options' => $this->ceremonies()->toJson($options),
        ]);
    }

    public function confirmEnrollment(Authenticatable&Model $user, Enrollment $enrollment, Request $request): ?Authenticator
    {
        // A registration challenge is single use too, whether or not this works.
        app(EnrollmentStore::class)->forget($this->key());

        $options = $enrollment->state('options');

        // Answered before, in another copy of the session. With the session
        // kept on the server the enrollment would be gone, so say the same.
        if (! is_string($options) || $this->once($options, $enrollment->expiresAt) === null) {
            throw Refused::because(RefusalReason::Expired, [
                $this->errorKey() => __('keyring::keyring.enrollment_expired'),
            ]);
        }

        $record = $this->ceremonies()->register($this->credential($request), $options, $this->profile);

        if ($record === null) {
            // "Check it and try again" would send someone round in circles
            // with a key this factor will never take.
            throw_if($this->profile->attestation, ValidationException::withMessages([
                $this->errorKey() => __('keyring::keyring.key_not_accepted'),
            ]));

            return null;
        }

        $id = Base64UrlSafe::encodeUnpadded($record->publicKeyCredentialId);

        // Already registered (to anyone), or longer than the column allows.
        if (strlen($id) > 512 || Keyring::authenticatorModel()::query()->where('credential_id', $id)->exists()) {
            return null;
        }

        return $this->makeAuthenticator([
            'name' => $this->nameFrom($request, $this->defaultName()),
            'credential_id' => $id,
            'public_key' => $this->ceremonies()->toJson($record),
            'sign_count' => $record->counter,
            'aaguid' => $record->aaguid->toRfc4122(),
            // Only a type that was checked against the app's roots is kept.
            'attestation' => $this->profile->attestation ? $record->attestationType : null,
            'transports' => $record->transports,
            'meta' => [
                'user_verified' => (bool) $record->uvInitialized,
                'backup_eligible' => (bool) $record->backupEligible,
                'backed_up' => (bool) $record->backupStatus,
            ],
        ]);
    }

    public function startsLogin(): bool
    {
        return $this->profile->primary;
    }

    public function answersChallenges(): bool
    {
        return true;
    }

    protected function defaultName(): string
    {
        return $this->profile->primary ? __('Passkey') : __('Security key');
    }

    protected function descriptor(Authenticator $authenticator): PublicKeyCredentialDescriptor
    {
        return $this->ceremonies()->descriptor((string) $authenticator->credential_id, $authenticator->transports ?? []);
    }

    /**
     * The credential from the request, as the JSON the library expects.
     */
    protected function credential(Request $request): string
    {
        $credential = Input::get($request, 'credential');

        return is_string($credential) ? $credential : (string) json_encode($credential);
    }

    protected function ceremonies(): Ceremonies
    {
        return app(Ceremonies::class);
    }

    /**
     * A key only counts as inherence when it verified the user (PIN or
     * biometrics), not just their presence.
     *
     * @return list<Category>
     */
    protected function categoriesFor(bool $userVerified): array
    {
        return $userVerified ? [Category::Possession, Category::Inherence] : [Category::Possession];
    }
}
