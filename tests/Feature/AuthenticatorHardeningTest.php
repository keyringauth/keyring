<?php

declare(strict_types=1);

use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Route;
use Illuminate\Validation\ValidationException;
use Keyring\Changes\AuthenticatorChanges;
use Keyring\Changes\FreezeSkips;
use Keyring\Enrollment\EnrollmentStore;
use Keyring\Enums\Assurance;
use Keyring\Enums\FreezeReason;
use Keyring\Events\AccessRefused;
use Keyring\Exceptions\UnregisteredFactor;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Http\Middleware\RequireFreshVerification;
use Keyring\Login\Requirement;
use Keyring\Login\StepUp;
use Keyring\Models\Authenticator;
use Keyring\Testing\VirtualAuthenticator;
use Keyring\Tests\Fixtures\User;

beforeEach(function () {
    $this->user = taylor();
});

it('removes one with the user as stored, so a password gone since the request loaded them isn\'t counted', function () {
    $passkey = Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create(['created_at' => now()->subMonth()]);
    $loaded = $this->user->fresh();
    // Another session removed the password meanwhile.
    $this->user->forceFill(['password' => null])->saveQuietly();

    expect(fn () => app(AuthenticatorChanges::class)->remove($loaded, $passkey->id))
        ->toThrow(fn (ValidationException $e) => expect($e->errors())->toHaveKey('authenticator'));

    expect($passkey->fresh())->not->toBeNull()
        ->and($loaded->password)->toBeNull();
});

it('refuses a removal for a user who is gone', function () {
    $passkey = Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create();
    $loaded = $this->user->fresh();
    User::query()->whereKey($this->user->getKey())->delete();

    expect(fn () => app(AuthenticatorChanges::class)->remove($loaded, $passkey->id))->toThrow(AuthenticationException::class);
});

it('refuses removals that would leave the account below its policy once recovery codes go too', function () {
    Keyring::require(Requirement::aal2());
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    Authenticator::factory()->recoveryCodes()->for($this->user, 'authenticatable')->create();

    $this->actingAs($this->user)->withAssurance(Assurance::AAL2)
        ->deleteJson(route('keyring.authenticators.destroy', $totp->id))
        ->assertUnprocessable()
        ->assertJsonValidationErrors('authenticator');

    expect($this->user->keyring->refresh()->all()->pluck('factor')->sort()->values()->all())->toBe(['password', 'recovery', 'totp']);
});

it('needs every factor signing in would, not just one, to manage authenticators', function () {
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->default()->create();

    $this->actingAs($this->user)->withAssurance(Assurance::AAL2)->freshAt(now()->subHour());

    $this->postJson(route('keyring.authenticators.store', 'totp'))->assertStatus(423);
    $this->inertia()->get(route('keyring.confirm.challenge'))->assertJsonPath('props.factor', 'totp');
    $this->flushHeaders();

    // One factor isn't enough for a user with two.
    $this->post(route('keyring.confirm.verify', 'totp'), ['code' => totpCode($totp->secret)]);
    $this->postJson(route('keyring.authenticators.store', 'totp'))->assertStatus(423);

    $this->post(route('keyring.confirm.verify', 'password'), ['password' => 'password']);
    $this->postJson(route('keyring.authenticators.store', 'totp'), ['password' => 'password'])->assertOk();
});

it('still lets password-only users confirm with their password', function () {
    $this->actingAs($this->user)->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());

    $this->postJson(route('keyring.authenticators.store', 'totp'))->assertStatus(423);
    $this->post(route('keyring.confirm.verify', 'password'), ['password' => 'password']);

    $this->postJson(route('keyring.authenticators.store', 'totp'), ['password' => 'password'])->assertOk();
});

it('refuses to enroll authenticators until the email address is verified', function () {
    // Only signed in at all where registration signs new users in.
    revealTakenAddresses();
    $this->user->forceFill(['email_verified_at' => null])->save();

    $this->actingAs($this->user)->withAssurance(Assurance::AAL1)
        ->postJson(route('keyring.authenticators.store', 'totp'))
        ->assertForbidden();
});

it('does not count a security key as a way to sign in on its own', function () {
    $this->user->forceFill(['password' => null])->saveQuietly();
    $passkey = Authenticator::factory()->for($this->user, 'authenticatable')->create(['factor' => 'passkey', 'name' => 'Passkey', 'credential_id' => 'a']);
    Authenticator::factory()->for($this->user, 'authenticatable')->create(['factor' => 'security-key', 'name' => 'Key', 'credential_id' => 'b']);

    Keyring::factors([Password::class, WebAuthn::passkeys(), WebAuthn::securityKeys()]);

    $this->actingAs($this->user)->withAssurance(Assurance::AAL3)
        ->deleteJson(route('keyring.authenticators.destroy', $passkey->id))
        ->assertUnprocessable();
});

it('never makes recovery codes the default', function () {
    $codes = Authenticator::factory()->recoveryCodes()->for($this->user, 'authenticatable')->create();

    $this->actingAs($this->user)->withAssurance(Assurance::AAL2)
        ->patchJson(route('keyring.authenticators.update', $codes->id), ['default' => true])
        ->assertJsonValidationErrors('default');
});

// An account can stop loading with no sign-out, deleted from another
// browser say, which leaves whatever it had begun in the session for
// whoever signs in on it next. What an enrollment remembers (the password
// typed, a proof that let it past the freeze) was given by the account that
// began it, and is no use to any other.
describe('an enrollment begun by an account that has since gone', function () {
    beforeEach(function () {
        $this->mallory = User::create(['name' => 'Mallory', 'email' => 'mallory@example.com', 'password' => 'mallory password', 'email_verified_at' => now()]);
    });

    /**
     * Mallory signs in with a key old enough to prove a change while an
     * account is frozen, and an authenticator app.
     */
    function malloryWithAKey(): VirtualAuthenticator
    {
        $key = new VirtualAuthenticator(synced: true);
        ['credential_id' => $id, 'credential' => $record] = passkeyRow(test()->mallory, $key);
        Authenticator::factory()->passkey()->established()->for(test()->mallory, 'authenticatable')->create(['credential_id' => $id, 'public_key' => $record]);
        $app = Authenticator::factory()->totp()->established()->for(test()->mallory, 'authenticatable')->default()->create();

        test()->post('/login', ['email' => 'mallory@example.com', 'password' => 'mallory password']);
        test()->post(route('keyring.login.verify', 'totp'), ['code' => totpCode($app->secret)])->assertRedirect('/dashboard');

        return $key;
    }

    /**
     * Mallory is deleted elsewhere, and the browser's next request finds
     * nobody signed in. Then the session is Taylor's: through Keyring's sign
     * in, which forgets them, or some other way that keeps them.
     */
    function handOver(bool $throughKeyring): void
    {
        test()->mallory->delete();
        Auth::forgetGuards();
        test()->get('/login');
        test()->assertGuest();

        if ($throughKeyring) {
            test()->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertRedirect();

            if (($totp = test()->user->authenticators()->where('factor', 'totp')->first()) !== null) {
                test()->post(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertRedirect('/dashboard');
            }

            expect(session()->has(EnrollmentStore::KEY))->toBeFalse()
                ->and(session()->has(FreezeSkips::OPTIONS))->toBeFalse();
        } else {
            // Taylor's session from the start, and Mallory's enrollments in
            // it all the same.
            $enrollments = session(EnrollmentStore::KEY);
            test()->flushSession();
            test()->actingAs(test()->user)->withAssurance(Assurance::AAL2)->withSession([EnrollmentStore::KEY => $enrollments]);
        }

        test()->assertAuthenticatedAs(test()->user);
    }

    it('doesn\'t take the password typed for it as the next account\'s', function (bool $throughKeyring) {
        $this->post('/login', ['email' => 'mallory@example.com', 'password' => 'mallory password'])->assertRedirect('/dashboard');
        $secret = $this->postJson(route('keyring.authenticators.store', 'totp'), ['password' => 'mallory password'])->assertOk()->json('enrollment.secret');

        handOver($throughKeyring);

        $this->postJson(route('keyring.authenticators.confirm', 'totp'), ['code' => totpCode($secret)])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['code' => __('keyring::keyring.enrollment_expired')]);

        expect($this->user->authenticators()->where('factor', 'totp')->exists())->toBeFalse();
    })->with(['through Keyring\'s sign in' => true, 'kept some other way' => false]);

    it('doesn\'t take a proof that let it past the freeze as the next account\'s', function (bool $throughKeyring) {
        // Mallory proves a change with a key, as a frozen account would.
        $key = malloryWithAKey();

        $options = $this->postJson(route('keyring.authenticators.proof-options', 'passkey'), ['action' => 'replace', 'target' => 'recovery'])->assertOk()->json('options');
        $this->postJson(route('keyring.authenticators.store', 'recovery'), ['proof' => ['factor' => 'passkey', 'credential' => $key->assert($options)]])->assertOk();

        // Taylor's account is frozen by a passkey added just now.
        $totp = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->default()->create();
        $codes = Authenticator::factory()->recoveryCodes()->established()->for($this->user, 'authenticatable')->create();
        Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create();
        expect(app(AuthenticatorChanges::class)->frozen($this->user))->not->toBeNull();

        handOver($throughKeyring);

        $this->postJson(route('keyring.authenticators.confirm', 'recovery'))
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['code' => __('keyring::keyring.enrollment_expired')]);

        expect($codes->fresh())->not->toBeNull()
            ->and($this->user->authenticators()->where('factor', 'recovery')->count())->toBe(1)
            ->and($totp->fresh())->not->toBeNull();
    })->with(['through Keyring\'s sign in' => true, 'kept some other way' => false]);

    it('forgets a challenge for getting past the freeze when someone signs in', function () {
        $key = malloryWithAKey();
        $this->postJson(route('keyring.authenticators.proof-options', 'passkey'), ['action' => 'replace', 'target' => 'recovery'])->assertOk();

        expect(session()->has(FreezeSkips::OPTIONS.'.passkey'))->toBeTrue();

        handOver(throughKeyring: true);
    });
});

describe('unregistered factors and shared-database invariants', function () {
    it('fails step-up closed across meets(), unlessReached(), and unlessFresh() when an unregistered factor exists', function () {
        Exceptions::fake();
        $totp = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->default()->create();
        Authenticator::factory()->for($this->user, 'authenticatable')->create([
            'factor' => 'made-up',
            'name' => 'Unknown key',
            'credential_id' => 'unknown-cred',
        ]);

        Route::middleware(['web', 'auth'])->get('/step-up-meets', fn (Request $request, StepUp $stepUp) => $stepUp->meets($request, Assurance::AAL2) ? 'ok' : 'denied');
        Route::middleware(['web', 'auth', 'keyring:aal2'])->get('/step-up-reached', fn () => 'ok');
        Route::middleware(['web', 'auth', 'keyring.fresh:30'])->get('/step-up-fresh', fn () => 'ok');

        $this->actingAs($this->user)->withAssurance(Assurance::AAL2)->freshAt(now());

        $this->get('/step-up-meets')->assertSee('denied');
        $this->getJson('/step-up-reached')->assertStatus(423);
        $this->getJson('/step-up-fresh')->assertStatus(423);

        expect($totp->fresh())->not->toBeNull();
        Exceptions::assertReported(fn (UnregisteredFactor $e) => str_contains($e->getMessage(), '[made-up]'));
    });

    it('freezes the account on a newly added unregistered factor and refuses managing it with 404', function () {
        Event::fake([AccessRefused::class]);
        $totp = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->default()->create();
        $unknown = Authenticator::factory()->for($this->user, 'authenticatable')->create([
            'factor' => 'made-up',
            'name' => 'Unknown key',
            'credential_id' => 'unknown-cred',
            'created_at' => now(),
        ]);

        $freeze = app(AuthenticatorChanges::class)->frozen($this->user);
        expect($freeze)->not->toBeNull()
            ->and($freeze->reason)->toBe(FreezeReason::NewAuthenticator);

        $this->actingAs($this->user)->withAssurance(Assurance::AAL2)
            ->withoutMiddleware(RequireFreshVerification::class);

        $this->patchJson(route('keyring.authenticators.update', $unknown->id), ['name' => 'Renamed'])
            ->assertNotFound();
        $this->deleteJson(route('keyring.authenticators.destroy', $unknown->id))
            ->assertNotFound();

        // The established TOTP cannot be renamed while frozen by the newly added unregistered factor.
        $this->patchJson(route('keyring.authenticators.update', $totp->id), ['name' => 'Hijacked'])
            ->assertUnprocessable()
            ->assertJsonValidationErrors('authenticator');

        Event::assertDispatched(AccessRefused::class, 2);
    });

    it('keeps recovery codes when an unregistered factor remains after removing the last registered factor', function () {
        $totp = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->default()->create();
        $codes = Authenticator::factory()->recoveryCodes()->established()->for($this->user, 'authenticatable')->create();
        Authenticator::factory()->for($this->user, 'authenticatable')->established()->create([
            'factor' => 'made-up',
            'name' => 'Unknown key',
            'credential_id' => 'unknown-cred',
        ]);

        app(AuthenticatorChanges::class)->forceRemove($this->user, $totp->id);

        expect($totp->fresh())->toBeNull()
            ->and($codes->fresh())->not->toBeNull();
    });

    it('keeps at most one default row across disabled or unregistered factors on add and update', function () {
        $unknown = Authenticator::factory()->for($this->user, 'authenticatable')->established()->default()->create([
            'factor' => 'made-up',
            'name' => 'Unknown default',
            'credential_id' => 'unknown-default',
        ]);

        $totp = Authenticator::factory()->totp()->make();
        app(AuthenticatorChanges::class)->add($this->user, app(Totp::class), $totp, passwordConfirmed: true);

        expect($totp->fresh()->is_default)->toBeFalse()
            ->and($unknown->fresh()->is_default)->toBeTrue();

        app(AuthenticatorChanges::class)->update($totp->fresh(), ['default' => true]);

        expect($totp->fresh()->is_default)->toBeTrue()
            ->and($unknown->fresh()->is_default)->toBeFalse()
            ->and($this->user->authenticators()->where('is_default', true)->count())->toBe(1);
    });

    it('skips non-answering default rows in UserKeyring::default()', function () {
        Authenticator::factory()->for($this->user, 'authenticatable')->default()->create([
            'factor' => 'sso',
            'name' => 'Google',
            'credential_id' => 'google-sub-1',
            'meta' => ['provider' => 'google', 'email' => 'taylor@example.com'],
        ]);
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create(['is_default' => false]);

        expect($this->user->keyring->refresh()->default()?->id)->toBe($totp->id);
    });
});
