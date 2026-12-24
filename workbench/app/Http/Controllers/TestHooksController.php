<?php

declare(strict_types=1);

namespace Workbench\App\Http\Controllers;

use CBOR\ByteStringObject;
use CBOR\MapItem;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\UnsignedIntegerObject;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Keyring\Changes\AuthenticatorChanges;
use Keyring\Changes\PasswordChanges;
use Keyring\Facades\Keyring;
use Keyring\Factors\RecoveryCodes;
use Keyring\Models\Authenticator;
use Keyring\WebAuthn\Ceremonies;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PragmaRX\Google2FA\Google2FA;
use Symfony\Component\Uid\Uuid;
use Webauthn\CredentialRecord;
use Webauthn\TrustPath\EmptyTrustPath;
use Workbench\App\Factors\Partner;
use Workbench\App\Models\User;
use Workbench\App\Providers\ContractServiceProvider;

/**
 * The contract suite's way in: what a test needs set up before it can talk
 * to Keyring over HTTP the way a browser does. Only the contract app has
 * these routes. contract/README.md is their spec, which any implementation's
 * contract app follows.
 */
class TestHooksController
{
    /**
     * A user with a verified address, who can sign in with a password.
     */
    public function user(Request $request): JsonResponse
    {
        $input = $request->validate([
            'email' => ['nullable', 'string', 'email'],
            'password' => ['nullable', 'string'],
            'name' => ['nullable', 'string'],
        ]);

        $email = Str::lower($input['email'] ?? 'user-'.Str::lower(Str::random(16)).'@example.test');
        // In passwordless mode, nobody has one.
        $password = ContractServiceProvider::passwordless() ? null : $input['password'] ?? 'correct horse battery staple';

        if (User::query()->where('email', $email)->exists()) {
            return new JsonResponse(['message' => 'That address already has an account.'], 409);
        }

        $user = User::create([
            'name' => $input['name'] ?? 'Contract User',
            'email' => $email,
            'password' => $password,
            'email_verified_at' => now(),
        ]);

        return new JsonResponse(['id' => $user->getKey(), 'email' => $email, 'password' => $password], 201);
    }

    /**
     * An authenticator app, set up and confirmed, and the secret it makes
     * its codes from.
     */
    public function totp(Request $request): JsonResponse
    {
        $user = $this->owner($request);
        $secret = app(Google2FA::class)->generateSecretKey(32);

        $this->add($user, [
            'factor' => 'totp',
            'name' => 'Authenticator app',
            'secret' => $secret,
            'meta' => ['algorithm' => 'sha1'],
        ]);

        return new JsonResponse(['secret' => $secret, 'algorithm' => 'SHA1', 'digits' => 6, 'period' => 30], 201);
    }

    /**
     * An emailed code as a sign-in method, confirmed, as if the user had
     * added it, or with "unconfirmed" a row left unconfirmed, as an app's
     * own code might leave one.
     */
    public function emailCode(Request $request): JsonResponse
    {
        $request->validate(['unconfirmed' => ['sometimes', 'boolean']]);
        $user = $this->owner($request);
        $authenticator = $this->add($user, ['factor' => 'email-code', 'name' => 'Email']);

        if ($request->boolean('unconfirmed')) {
            $authenticator->forceFill(['confirmed_at' => null])->save();
        }

        return new JsonResponse(['id' => $authenticator->id], 201);
    }

    /**
     * An authenticator of a factor this contract app doesn't register
     * ("legacy"), as another app sharing the database might store.
     */
    public function unregisteredFactor(Request $request): JsonResponse
    {
        $request->validate(['unconfirmed' => ['sometimes', 'boolean']]);
        $user = $this->owner($request);
        $authenticator = $this->add($user, [
            'factor' => 'legacy',
            'name' => 'Legacy key',
            'credential_id' => 'legacy-'.Str::ulid()->toBase32(),
        ]);

        if ($request->boolean('unconfirmed')) {
            $authenticator->forceFill(['confirmed_at' => null])->save();
        }

        return new JsonResponse(['id' => $authenticator->id], 201);
    }

    /**
     * A fresh set of recovery codes.
     */
    public function recoveryCodes(Request $request): JsonResponse
    {
        $user = $this->owner($request);
        ['codes' => $codes, 'secret' => $secret] = app(RecoveryCodes::class)->generate();

        $this->add($user, ['factor' => 'recovery', 'name' => 'Recovery codes', 'secret' => $secret]);

        return new JsonResponse(['codes' => $codes], 201);
    }

    /**
     * A passkey whose private key the test holds: the credential ID it
     * answers with, and its P-256 public key as a JWK. The answer is the user
     * handle the key is to send back when it signs.
     */
    public function passkey(Request $request): JsonResponse
    {
        $input = $request->validate([
            'credentialId' => ['required', 'string', 'regex:/^[A-Za-z0-9_-]{16,512}$/'],
            'publicKey' => ['required', 'array'],
            'publicKey.kty' => ['required', 'in:EC'],
            'publicKey.crv' => ['required', 'in:P-256'],
            'publicKey.x' => ['required', 'string', 'regex:/^[A-Za-z0-9_-]{43}$/'],
            'publicKey.y' => ['required', 'string', 'regex:/^[A-Za-z0-9_-]{43}$/'],
        ]);

        $user = $this->owner($request);
        $ceremonies = app(Ceremonies::class);
        $userHandle = $ceremonies->userHandle($user);

        // The key as COSE, the form WebAuthn registers it in.
        $cose = (string) MapObject::create([
            MapItem::create(UnsignedIntegerObject::create(1), UnsignedIntegerObject::create(2)),     // kty: EC2
            MapItem::create(UnsignedIntegerObject::create(3), NegativeIntegerObject::create(-7)),    // alg: ES256
            MapItem::create(NegativeIntegerObject::create(-1), UnsignedIntegerObject::create(1)),    // crv: P-256
            MapItem::create(NegativeIntegerObject::create(-2), ByteStringObject::create(Base64UrlSafe::decodeNoPadding($input['publicKey']['x']))),
            MapItem::create(NegativeIntegerObject::create(-3), ByteStringObject::create(Base64UrlSafe::decodeNoPadding($input['publicKey']['y']))),
        ]);

        $record = CredentialRecord::create(
            publicKeyCredentialId: Base64UrlSafe::decodeNoPadding($input['credentialId']),
            type: 'public-key',
            transports: ['internal'],
            attestationType: 'none',
            trustPath: EmptyTrustPath::create(),
            aaguid: Uuid::fromString('00000000-0000-0000-0000-000000000000'),
            credentialPublicKey: $cose,
            userHandle: $userHandle,
            counter: 0,
            backupEligible: false,
            backupStatus: false,
            uvInitialized: true,
        );

        $this->add($user, [
            'factor' => 'passkey',
            'name' => 'Passkey',
            'secret' => null,
            'credential_id' => $input['credentialId'],
            'public_key' => $ceremonies->toJson($record),
            'sign_count' => 0,
            'aaguid' => '00000000-0000-0000-0000-000000000000',
            'transports' => ['internal'],
            'meta' => ['user_verified' => true, 'backup_eligible' => false, 'backed_up' => false],
        ]);

        return new JsonResponse(['userHandle' => Base64UrlSafe::encodeUnpadded($userHandle)], 201);
    }

    /**
     * The user's rows in keyring_events, oldest first, as the table holds
     * them: the times as they're stored, so a test sees the format the other
     * implementation reads. A read, so a 200.
     */
    public function securityLog(Request $request): JsonResponse
    {
        $user = $this->owner($request);

        $events = DB::table('keyring_events')
            ->where('authenticatable_type', $user->getMorphClass())
            ->where('authenticatable_id', $user->getKey())
            ->orderBy('id')
            ->get()
            ->map(fn (object $row) => [
                'type' => $row->type,
                'severity' => $row->severity,
                'factor' => $row->factor,
                'device_id' => $row->device_id,
                'ip' => $row->ip,
                'user_agent' => $row->user_agent,
                'request_id' => $row->request_id,
                'meta' => is_string($row->meta) ? json_decode($row->meta, true) : null,
                'seen_at' => $row->seen_at,
                'created_at' => $row->created_at,
            ]);

        return new JsonResponse(['events' => $events]);
    }

    /**
     * The user's records in keyring_sessions that weren't replaced, oldest
     * first, with the notes the sweep reads: why each ended, and whether its
     * end was announced. A read, so a 200.
     */
    public function sessionRecords(Request $request): JsonResponse
    {
        $user = $this->owner($request);

        $records = DB::table(config('keyring.sessions.table', 'keyring_sessions'))
            ->where('user_id', (string) $user->getKey())
            ->whereNull('replaced_by')
            ->oldest('authenticated_at')
            ->orderBy('id')
            ->get()
            ->map(fn (object $row) => [
                'ended' => $row->revoked_at !== null,
                'end_reason' => $row->end_reason,
                'announced' => $row->announced_at !== null,
                'announce_attempts' => (int) $row->announce_attempts,
            ]);

        return new JsonResponse(['records' => $records]);
    }

    /**
     * The email sent to an address, oldest first, as the listener in
     * ContractServiceProvider kept it. A read, so a 200. The address needn't
     * have an account: registering one that's free mails it before there is.
     */
    public function mail(Request $request): JsonResponse
    {
        $email = Str::lower($request->validate(['email' => ['required', 'string']])['email']);
        $kept = @file_get_contents(ContractServiceProvider::mailPath());

        $mail = collect(explode("\n", is_string($kept) ? $kept : ''))
            ->filter()
            ->map(fn (string $line) => json_decode($line, true))
            ->filter(fn (mixed $sent) => is_array($sent) && in_array($email, $sent['to'] ?? [], true))
            ->map(fn (array $sent) => ['subject' => $sent['subject'], 'text' => $sent['text'], 'html' => $sent['html']])
            ->values();

        return new JsonResponse(['mail' => $mail]);
    }

    /**
     * Hold the user until they choose a new password.
     */
    public function passwordHold(Request $request): JsonResponse
    {
        $user = $this->owner($request);
        $reason = $request->validate(['reason' => ['nullable', 'string']])['reason'] ?? null;

        return new JsonResponse(['held' => Keyring::requirePasswordChange($user, $reason)], 201);
    }

    /**
     * What a support tool does to an account: take sign-in methods off it,
     * and set a password without the one there was.
     */
    public function support(Request $request): JsonResponse
    {
        $input = $request->validate(['removes' => ['nullable', 'string'], 'setsPassword' => ['sometimes', 'boolean']]);
        $user = $this->owner($request);
        $password = $request->boolean('setsPassword') ? 'support-'.Str::lower(Str::random(10)).' orchard' : null;

        match ($input['removes'] ?? null) {
            null => null,
            'all' => app(AuthenticatorChanges::class)->forceRemoveAll($user),
            default => app(AuthenticatorChanges::class)->forceRemoveFactor($user, $input['removes']),
        };

        if ($password !== null) {
            app(PasswordChanges::class)->change($user, function () use ($user, $password): void {
                $user->forceFill(['password' => $password])->save();
            }, null);
        }

        return new JsonResponse(['password' => $password], 201);
    }

    /**
     * Give the user a new name, which is what the app's own rules (who may
     * sign in, who may have a password, the policy) go by.
     */
    public function name(Request $request): JsonResponse
    {
        // Both fields first, then the address, as the Rust and Go apps check them.
        $name = $request->validate([
            'email' => ['required', 'string'],
            'name' => ['required', 'string', 'max:255'],
        ])['name'];
        $user = $this->owner($request);

        $user->forceFill(['name' => $name])->save();

        return new JsonResponse(['name' => $name], 201);
    }

    /**
     * A one-time token for the app's own `partner` factor, naming the user.
     */
    public function partnerToken(Request $request): JsonResponse
    {
        return new JsonResponse(['token' => Partner::issue($this->owner($request))], 201);
    }

    /**
     * The user the request's "email" names, or a 404.
     */
    protected function owner(Request $request): User
    {
        $email = $request->validate(['email' => ['required', 'string']])['email'];

        return User::query()->where('email', Str::lower($email))->firstOr(fn () => abort(new JsonResponse(['message' => 'Nobody has that address.'], 404)));
    }

    /**
     * Give the user an authenticator, confirmed as one set up through the
     * usual flow would be, now or "addedDaysAgo" days ago.
     *
     * @param  array<string, mixed>  $attributes
     */
    protected function add(User $user, array $attributes): Authenticator
    {
        // Added that many days ago, as "addedDaysAgo" asks, so a test can
        // have one the account has had long enough to be established.
        request()->validate(['addedDaysAgo' => ['sometimes', 'integer', 'min:0', 'max:3650']]);
        $at = now()->subDays(request()->integer('addedDaysAgo'));

        $authenticator = new Authenticator($attributes);
        $authenticator->forceFill(['confirmed_at' => $at, 'created_at' => $at, 'updated_at' => $at]);
        $authenticator->authenticatable()->associate($user);
        $authenticator->save();

        return $authenticator;
    }
}
