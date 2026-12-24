<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;
use Illuminate\Routing\RouteCollection;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Route;
use Keyring\Enums\Assurance;
use Keyring\Enums\Category;
use Keyring\Enums\Purpose;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\SingleSignOn;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Features;
use Keyring\Login\Attempt;
use Keyring\Login\Requirement;
use Keyring\Models\Authenticator;
use Keyring\Models\FailureCount;
use Keyring\Sessions\SessionAssurance;
use Keyring\Support\KeyedHash;
use Keyring\Testing\VirtualAuthenticator;
use Keyring\Tests\Fixtures\AdminUser;
use Keyring\Tests\Fixtures\Staff;
use Keyring\WebAuthn\Ceremonies;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialCreationOptions;

beforeEach(function () {
    Keyring::factors([
        Password::class,
        Totp::class,
        WebAuthn::passkeys(),
        WebAuthn::securityKeys(),
        RecoveryCodes::class,
    ]);

    $this->user = taylor();
});

/**
 * A session that just proved the password and every key the account has,
 * which is what adding another one takes.
 */
function provedEveryKey(): void
{
    $keys = Keyring::for(test()->user)->all()->reject->isVirtual()->all();

    test()->actingAs(test()->user);
    $keys === [] ? test()->withAssurance(Assurance::AAL2) : test()->verifiedWith(...$keys);
}

function enroll(string $factor, VirtualAuthenticator $key, string $name = 'My key'): void
{
    provedEveryKey();

    $options = test()->postJson(route('keyring.authenticators.store', $factor), ['password' => 'password'])->assertOk()->json('enrollment.options');

    test()->postJson(route('keyring.authenticators.confirm', $factor), [
        'credential' => $key->register($options),
        'name' => $name,
    ])->assertOk();

    test()->post('/logout');
}

it('registers a passkey', function () {
    $key = new VirtualAuthenticator;

    enroll('passkey', $key, 'MacBook');

    $passkey = $this->user->keyring->of('passkey')->first();

    expect($passkey->name)->toBe('MacBook')
        ->and($passkey->meta('user_verified'))->toBeTrue()
        ->and($passkey->factor()->categories($passkey))->toBe([Category::Possession, Category::Inherence]);
});

it('keeps the user handle a user\'s keys already have when app_key changes', function () {
    enroll('passkey', new VirtualAuthenticator);
    $handle = app(Ceremonies::class)->userHandle($this->user);

    config(['app.key' => 'base64:'.base64_encode(random_bytes(32)), 'app.previous_keys' => [config('app.key')]]);

    provedEveryKey();
    $options = test()->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->json('enrollment.options');

    expect(Base64UrlSafe::decodeNoPadding($options['user']['id']))->toBe($handle);
});

it('names the relying party by its id, whatever the app is called', function () {
    config(['app.name' => 'Acme', 'keyring.webauthn.relying_party.id' => 'acme.example']);
    provedEveryKey();

    expect($this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->assertOk()->json('enrollment.options.rp'))
        ->toBe(['id' => 'acme.example', 'name' => 'acme.example']);
});

it('reads back options that name the relying party, as ones stored before did', function () {
    provedEveryKey();
    $options = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->assertOk()->json('enrollment.options');

    $read = app(Ceremonies::class)->fromJson(json_encode([...$options, 'rp' => ['id' => 'localhost', 'name' => 'Acme']]), PublicKeyCredentialCreationOptions::class);

    expect($read->rp->id)->toBe('localhost')
        ->and($read->challenge)->toBe(Base64UrlSafe::decodeNoPadding($options['challenge']));
});

it('gives two kinds of account that share an id their own user handles', function () {
    provedEveryKey();
    $forUser = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->assertOk()->json('enrollment.options.user.id');

    // Staff accounts are made by admins, not registered, so needn't verify an email.
    config(['keyring.features' => array_values(array_diff(Features::all(), [Features::registration()]))]);
    $staff = staff();
    $this->flushSession();
    $this->actingAs($staff)->withAssurance(Assurance::AAL2);
    $forStaff = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->assertOk()->json('enrollment.options.user.id');

    // An authenticator keeps one passkey per handle, so a shared one would
    // let either account's new passkey replace the other's.
    expect($staff->getKey())->toBe($this->user->getKey())
        ->and($forStaff)->not->toBe($forUser)
        ->and(Base64UrlSafe::decodeNoPadding($forUser))->toBe(KeyedHash::make(KeyedHash::USER_HANDLES, $this->user->getMorphClass().':'.$this->user->getKey()))
        ->and(Base64UrlSafe::decodeNoPadding($forStaff))->toBe(KeyedHash::make(KeyedHash::USER_HANDLES, $staff->getMorphClass().':'.$staff->getKey()));
});

it('keeps each kind of account\'s handle its own once both have a key', function () {
    $ceremonies = app(Ceremonies::class);
    $userKey = new VirtualAuthenticator;
    enroll('passkey', $userKey);
    $user = $this->user;

    config(['keyring.features' => array_values(array_diff(Features::all(), [Features::registration()]))]);
    $this->user = staff();
    enroll('passkey', new VirtualAuthenticator);

    // Each reads its handle back from its own key, never the other model's.
    $stored = fn ($owner) => $ceremonies->record(Authenticator::query()->ownedBy($owner)->where('factor', 'passkey')->sole()->public_key)->userHandle;

    expect($stored($user))->toBe($ceremonies->userHandle($user))
        ->and($stored($this->user))->toBe($ceremonies->userHandle($this->user))
        ->and($ceremonies->userHandle($user))->not->toBe($ceremonies->userHandle($this->user));

    // And the user's key, answering with its own handle, still signs them in.
    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $userKey->assert($options)])->assertRedirect('/dashboard');
    $this->assertAuthenticatedAs($user);
});

it('signs in with a passkey alone, without a username', function (VirtualAuthenticator $key) {
    enroll('passkey', $key);

    $options = $this->getJson(route('keyring.login.options', 'passkey'))
        ->assertOk()
        ->assertJsonPath('options.allowCredentials', [])
        ->json('options');

    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])
        ->assertRedirect('/dashboard');

    // It stays on its device, by its own account: without attestation
    // that's a second factor, not AAL3.
    $this->assertAuthenticatedAs($this->user);
    expect(app(SessionAssurance::class)->level())->toBe(Assurance::AAL2)
        ->and(Requirement::aal2()->deviceBound()->isMetBy(app(SessionAssurance::class)->all()))->toBeTrue();
})->with([
    'P-256' => fn () => new VirtualAuthenticator,
    'Ed25519' => fn () => VirtualAuthenticator::eddsa(),
]);

// A passkey names its account by the credential. A username sent with one
// is nothing to count against whoever has that name.
it('counts nothing against an account whose username is sent along with someone else\'s passkey', function () {
    config(['keyring.limits.per_account' => 2, 'keyring.limits.per_ip' => 1000, 'keyring.limits.consecutive' => 3]);
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);
    $this->post('/logout');
    $this->flushSession();
    $this->app['auth']->forgetGuards();

    // Anyone, with a key the app has never seen.
    foreach (range(1, 6) as $attempt) {
        $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');

        $this->postJson(route('keyring.login.factor', 'passkey'), ['email' => 'taylor@example.com', 'credential' => new VirtualAuthenticator()->assert($options)])
            ->assertUnprocessable();
    }

    expect(FailureCount::query()->count())->toBe(0);

    // The account's own passkey still signs in.
    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
    $this->post(route('keyring.login.factor', 'passkey'), ['email' => 'taylor@example.com', 'credential' => $key->assert($options)])->assertRedirect('/dashboard');
    $this->assertAuthenticatedAs($this->user);
});

it('fails a passkey that has no public key to check, like any other wrong proof', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);
    Authenticator::query()->update(['public_key' => null]);

    $options = $this->getJson('/login/passkey/options')->assertOk()->json('options');

    $this->postJson('/login/passkey', ['credential' => $key->assert($options)])
        ->assertJsonValidationErrors('credential');
    $this->assertGuest();
});

it('fails a key whose stored record can not be read, and lets the user add another', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);
    Authenticator::query()->update(['public_key' => '{"counter":0}']);

    $options = $this->getJson('/login/passkey/options')->assertOk()->json('options');
    $this->postJson('/login/passkey', ['credential' => $key->assert($options)])->assertJsonValidationErrors('credential');
    $this->assertGuest();

    provedEveryKey();
    $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->assertOk();
});

it('caps a passkey that syncs at aal2, as nist does', function () {
    $key = new VirtualAuthenticator(synced: true);
    enroll('passkey', $key);

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])->assertRedirect('/dashboard');

    expect(app(SessionAssurance::class)->level())->toBe(Assurance::AAL2)
        ->and($this->user->keyring->canMeet(Requirement::aal3()))->toBeFalse();
});

it('keeps whether a passkey has been backed up, as it reports it on every sign in', function () {
    // One that can sync, and hasn't yet.
    $key = new VirtualAuthenticator(synced: true, backedUp: false);
    enroll('passkey', $key);

    $passkey = fn () => Authenticator::where('factor', 'passkey')->sole();

    expect($passkey()->meta('backup_eligible'))->toBeTrue()
        ->and($passkey()->meta('backed_up'))->toBeFalse();

    foreach ([true, false] as $backedUp) {
        $key->backedUp = $backedUp;

        $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
        $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])->assertRedirect('/dashboard');

        expect($passkey()->meta('backed_up'))->toBe($backedUp)
            ->and($passkey()->meta('backup_eligible'))->toBeTrue();

        $this->post('/logout');
    }
});

it('records a key that can not sync as not backed up, and one that syncs as backed up', function (VirtualAuthenticator $key, bool $backedUp) {
    enroll('passkey', $key);

    expect(Authenticator::where('factor', 'passkey')->sole()->meta('backed_up'))->toBe($backedUp);
})->with([
    'device bound' => [fn () => new VirtualAuthenticator, false],
    'synced' => [fn () => new VirtualAuthenticator(synced: true), true],
]);

it('will not sign in with a passkey that belongs to another model with the same id', function () {
    $user = $this->user;
    $key = new VirtualAuthenticator;
    // Staff accounts are made by admins, not registered, so needn't verify an email.
    config(['keyring.features' => array_values(array_diff(Features::all(), [Features::registration()]))]);
    $this->user = staff();
    enroll('passkey', $key);

    expect($this->user->getKey())->toBe($user->getKey())
        ->and(Authenticator::where('factor', 'passkey')->sole()->authenticatable_type)->toBe(Staff::class);

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');

    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])
        ->assertSessionHasErrors(['credential' => __('auth.failed')]);

    $this->assertGuest();
    Auth::forgetGuards();
    $this->get(route('keyring.confirm.challenge'))->assertRedirect(route('login'));
    expect(Authenticator::where('factor', 'passkey')->sole()->last_used_at)->toBeNull();

});

it('leaves the owner check to a guard provider that is not eloquent', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $found = null;
    config(['auth.providers.users.driver' => 'custom']);
    Auth::provider('custom', function () use (&$found) {
        return Mockery::mock(UserProvider::class, ['retrieveById' => $found]);
    });

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])
        ->assertSessionHasErrors(['credential' => __('auth.failed')]);
    $this->assertGuest();

    $found = $this->user;

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])
        ->assertRedirect('/dashboard');
    $this->assertAuthenticatedAs($this->user);
});

it('signs in a subclass of the guard\'s model with its passkey', function () {
    $key = new VirtualAuthenticator;
    $this->user = AdminUser::query()->findOrFail($this->user->getKey());
    enroll('passkey', $key);

    expect(Authenticator::where('factor', 'passkey')->sole()->authenticatable_type)->toBe(AdminUser::class);

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');

    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])
        ->assertRedirect('/dashboard');

    $this->assertAuthenticated();
});

it('still signs a user in with their own passkey when another model has the same id', function () {
    $key = new VirtualAuthenticator;
    $staff = staff();
    enroll('passkey', $key);

    expect($staff->getKey())->toBe($this->user->getKey());

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');

    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])
        ->assertRedirect('/dashboard');

    $this->assertAuthenticatedAs($this->user);
});

it('signs in the other model with its passkey when that model is behind keyring\'s guard', function () {
    config([
        'auth.providers.staff' => ['driver' => 'eloquent', 'model' => Staff::class],
        'auth.guards.staff' => ['driver' => 'session', 'provider' => 'staff'],
        'auth.defaults.guard' => 'staff',
        'keyring.guard' => 'staff',
    ]);
    Route::setRoutes(new RouteCollection);
    Keyring::routes();

    $key = new VirtualAuthenticator;
    // Staff accounts are made by admins, not registered, so needn't verify an email.
    config(['keyring.features' => array_values(array_diff(Features::all(), [Features::registration()]))]);
    $this->user = staff();
    enroll('passkey', $key);

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');

    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])
        ->assertRedirect('/dashboard');

    $this->assertAuthenticatedAs($this->user, 'staff');
});

it('keeps credential ids unique across models', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    // Staff accounts are made by admins, not registered, so needn't verify an email.
    config(['keyring.features' => array_values(array_diff(Features::all(), [Features::registration()]))]);
    $this->user = staff();
    $this->actingAs($this->user)->withAssurance(Assurance::AAL2);
    $options = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->assertOk()->json('enrollment.options');

    $this->postJson(route('keyring.authenticators.confirm', 'passkey'), ['credential' => $key->register($options)])
        ->assertUnprocessable();

    expect(Authenticator::where('factor', 'passkey')->count())->toBe(1);
});

it('uses a security key as a second factor', function () {
    $key = new VirtualAuthenticator(userVerification: false);
    enroll('security-key', $key);

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertRedirect(route('keyring.login.challenge'));

    $options = $this->inertia()->get(route('keyring.login.challenge'))
        ->assertJsonPath('props.factor', 'security-key')
        ->json('props.challenge.options');

    expect($options['allowCredentials'])->toHaveCount(1);

    $this->post(route('keyring.login.verify', 'security-key'), ['credential' => $key->assert($options)])
        ->assertRedirect('/dashboard');

    $this->assertAuthenticatedAs($this->user);
    expect(app(SessionAssurance::class)->level())->toBe(Assurance::AAL2)
        ->and($this->user->keyring->refresh()->canMeet(Requirement::aal3()))->toBeFalse()
        ->and($this->user->keyring->canMeet(Requirement::aal2()->deviceBound()))->toBeTrue();
});

it('does not let a security key sign in without a password', function () {
    $key = new VirtualAuthenticator(userVerification: false);
    enroll('security-key', $key);

    $this->getJson(route('keyring.login.options', 'security-key'))->assertNotFound();

    $this->post(route('keyring.login.factor', 'security-key'), ['credential' => $key->assert(['challenge' => 'x', 'rpId' => 'localhost'])])
        ->assertNotFound();

    $this->assertGuest();
});

it('only counts inherence when the key verified the user', function () {
    Keyring::require(Requirement::factors(3));
    $key = new VirtualAuthenticator(userVerification: false);
    enroll('security-key', $key);

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $options = $this->inertia()->get(route('keyring.login.challenge'))->json('props.challenge.options');
    $this->post(route('keyring.login.verify', 'security-key'), ['credential' => $key->assert($options)]);

    $this->assertGuest();
});

it('makes a security key verify its user when the factor requires it', function () {
    Keyring::factors([Password::class, WebAuthn::passkeys()->requireUserVerification(false), WebAuthn::securityKeys()->requireUserVerification()]);
    provedEveryKey();

    $options = fn (string $factor) => test()->postJson(route('keyring.authenticators.store', $factor), ['password' => 'password'])->assertOk()->json('enrollment.options');

    expect($options('passkey')['authenticatorSelection']['userVerification'])->toBe('preferred')
        ->and($options('security-key')['authenticatorSelection']['userVerification'])->toBe('required');

    $this->postJson(route('keyring.authenticators.confirm', 'security-key'), [
        'credential' => new VirtualAuthenticator(userVerification: false)->register($options('security-key')),
    ])->assertJsonValidationErrors('credential');

    expect(Authenticator::query()->exists())->toBeFalse();

    $key = new VirtualAuthenticator;
    enroll('security-key', $key);

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $options = $this->inertia()->get(route('keyring.login.challenge'))->json('props.challenge.options');

    expect($options['userVerification'])->toBe('required');

    $this->post(route('keyring.login.verify', 'security-key'), ['credential' => $key->assert($options)])->assertRedirect('/dashboard');
});

it('adds a second kind of security key under its own name', function () {
    Keyring::factors([Password::class, WebAuthn::securityKeys(), WebAuthn::securityKeys()->as('staff-key')]);

    $key = new VirtualAuthenticator(userVerification: false);
    enroll('staff-key', $key);

    expect(Authenticator::query()->sole()->factor)->toBe('staff-key');

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $options = $this->inertia()->get(route('keyring.login.challenge'))
        ->assertJsonPath('props.factor', 'staff-key')
        ->json('props.challenge.options');

    $this->post(route('keyring.login.verify', 'staff-key'), ['credential' => $key->assert($options)])->assertRedirect('/dashboard');
    $this->assertAuthenticatedAs($this->user);
});

it('refuses a sign in answered with a registration, and a registration answered with a sign in', function () {
    Exceptions::fake();
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $options = $this->getJson('/login/passkey/options')->assertOk()->json('options');
    $registration = $key->register(['challenge' => $options['challenge'], 'rp' => ['id' => $options['rpId']], 'user' => ['id' => Base64UrlSafe::encodeUnpadded('someone')]]);

    $this->postJson('/login/passkey', ['credential' => $registration])->assertJsonValidationErrors('credential');
    $this->assertGuest();

    provedEveryKey();
    $options = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->assertOk()->json('enrollment.options');

    $this->postJson(route('keyring.authenticators.confirm', 'passkey'), [
        'credential' => new VirtualAuthenticator()->assert(['challenge' => $options['challenge'], 'rpId' => $options['rp']['id']]),
    ])->assertJsonValidationErrors('credential');

    expect(Authenticator::where('factor', 'passkey')->count())->toBe(1);
    Exceptions::assertNothingReported();
});

it('accepts any of the user\'s keys, not just the one shown', function () {
    $first = new VirtualAuthenticator(userVerification: false);
    $second = new VirtualAuthenticator(userVerification: false);
    enroll('security-key', $first, 'First');
    enroll('security-key', $second, 'Second');

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $options = $this->inertia()->get(route('keyring.login.challenge'))
        ->assertJsonPath('props.authenticator.name', 'First')
        ->json('props.challenge.options');

    $this->post(route('keyring.login.verify', 'security-key'), ['credential' => $second->assert($options)])
        ->assertRedirect('/dashboard');

    expect($this->user->keyring->refresh()->of('security-key')->firstWhere('name', 'Second')->last_used_at)->not->toBeNull();
});

it('rejects responses from another origin', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');

    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options, origin: 'https://evil.example')])
        ->assertSessionHasErrors('credential');

    $this->assertGuest();
});

it('rejects a replayed challenge', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
    $credential = $key->assert($options);

    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $credential])->assertRedirect('/dashboard');
    $this->post('/logout');

    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $credential])->assertSessionHasErrors('credential');
    $this->assertGuest();
});

it('rejects a cloned key whose counter went backwards', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)]);
    $this->post('/logout');

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->rewindCounter()->assert($options)])
        ->assertSessionHasErrors('credential');
});

it('will not register the same key twice', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    provedEveryKey();
    $options = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->json('enrollment.options');

    expect($options['excludeCredentials'])->toHaveCount(1);

    $this->postJson(route('keyring.authenticators.confirm', 'passkey'), ['credential' => $key->register($options)])
        ->assertUnprocessable();
});

it('excludes only keys, not a linked single sign-on account, from a new key', function () {
    Keyring::factors([Password::class, WebAuthn::passkeys(), WebAuthn::securityKeys(), RecoveryCodes::class, SingleSignOn::class]);
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);
    Authenticator::factory()->sso()->for($this->user, 'authenticatable')->create();
    // A key of a factor this app doesn't register, never confirmed, as
    // another app sharing the database may have left one.
    $other = Authenticator::factory()->securityKey()->unconfirmed()->for($this->user, 'authenticatable')->create(['factor' => 'backup-key']);

    provedEveryKey();

    foreach (['passkey', 'security-key'] as $factor) {
        $options = $this->postJson(route('keyring.authenticators.store', $factor), ['password' => 'password'])
            ->assertOk()
            ->json('enrollment.options');

        expect(array_column($options['excludeCredentials'], 'id'))->toEqualCanonicalizing([
            $this->user->keyring->of('passkey')->first()->credential_id,
            $other->credential_id,
        ]);
    }
});

it('lets a passkey satisfy a phishing resistant policy', function () {
    Keyring::require(Requirement::aal2()->phishingResistant());
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);
    $this->travel(1)->minutes();

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertRedirect(route('keyring.login.challenge'));

    $response = $this->inertia()->get(route('keyring.login.challenge'))->assertJsonPath('props.factor', 'passkey');

    expect(collect($response->json('props.alternatives'))->pluck('factor'))->not->toContain('totp', 'recovery');

    $this->post(route('keyring.login.verify', 'passkey'), ['credential' => $key->assert($response->json('props.challenge.options'))])
        ->assertRedirect('/dashboard');
});

it('has no origin, without failing, when the app has no url', function () {
    config(['app.url' => null]);

    expect(app(Ceremonies::class)->origins())->toBe([])
        ->and(app(Ceremonies::class)->relyingPartyId())->toBe('localhost');
});

// The library would otherwise fall back to any https origin on the relying
// party's host, on any port.
it('refuses every response, and reports why, when no origin is a full url', function (array $config) {
    $key = new VirtualAuthenticator(origin: 'https://example.test');
    config(['app.url' => 'https://example.test']);
    enroll('passkey', $key);

    config(['keyring.webauthn.relying_party.id' => 'example.test', ...$config]);
    Exceptions::fake();

    foreach (['https://example.test', 'https://example.test:8443'] as $origin) {
        $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');

        $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options, origin: $origin)])
            ->assertSessionHasErrors();
        $this->assertGuest();
    }

    Exceptions::assertReported(fn (LogicException $e) => str_contains($e->getMessage(), 'no origin'));
})->with([
    'no app url' => [['app.url' => null]],
    'an app url without a scheme' => [['app.url' => 'example.test']],
    'origins listed as host names' => [['keyring.webauthn.origins' => ['example.test']]],
]);

it('answers from the app\'s own origin by default, port and all', function () {
    config(['app.url' => 'http://localhost:8765']);
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');

    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])->assertRedirect('/dashboard');
});

it('does not let a usernameless challenge finish the second factor of a password login', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    // Autofill on the login page minted this, then the user typed a password.
    $usernameless = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertRedirect(route('keyring.login.challenge'));

    $this->post(route('keyring.login.verify', 'passkey'), ['credential' => $key->assert($usernameless)])
        ->assertSessionHasErrors('credential');
    $this->assertGuest();

    // The challenge page's own still works.
    $options = $this->inertia()->get(route('keyring.login.challenge'))->json('props.challenge.options');
    $this->post(route('keyring.login.verify', 'passkey'), ['credential' => $key->assert($options)])
        ->assertRedirect('/dashboard');
});

it('does not let a usernameless challenge confirm a step-up', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $usernameless = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');

    $this->actingAs($this->user);
    $this->inertia()->get(route('keyring.confirm.challenge', 'password'))->assertJsonPath('props.factor', 'password');

    $this->post(route('keyring.confirm.verify', 'passkey'), ['credential' => $key->assert($usernameless)])
        ->assertSessionHasErrors('credential');

    $options = $this->inertia()->get(route('keyring.confirm.challenge', 'passkey'))->json('props.challenge.options');
    $this->post(route('keyring.confirm.verify', 'passkey'), ['credential' => $key->assert($options)])
        ->assertSessionHasNoErrors();
});

it('spends a usernameless challenge even when the key that answered is unknown', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');

    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => new VirtualAuthenticator()->assert($options)])
        ->assertSessionHasErrors('credential');
    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])
        ->assertSessionHasErrors('credential');
    $this->assertGuest();

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
    $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])
        ->assertRedirect('/dashboard');
});

it('spends a second factor challenge even when the key that answered is unknown', function () {
    $key = new VirtualAuthenticator(userVerification: false);
    enroll('security-key', $key);

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $options = $this->inertia()->get(route('keyring.login.challenge'))->json('props.challenge.options');

    $this->post(route('keyring.login.verify', 'security-key'), ['credential' => new VirtualAuthenticator(userVerification: false)->assert($options)])
        ->assertSessionHasErrors('credential');
    $this->post(route('keyring.login.verify', 'security-key'), ['credential' => $key->assert($options)])
        ->assertSessionHasErrors('credential');
    $this->assertGuest();

    $options = $this->inertia()->get(route('keyring.login.challenge'))->json('props.challenge.options');
    $this->post(route('keyring.login.verify', 'security-key'), ['credential' => $key->assert($options)])
        ->assertRedirect('/dashboard');
});

it('spends a registration challenge when the confirm fails', function () {
    $key = new VirtualAuthenticator;
    $this->actingAs($this->user)->withAssurance(Assurance::AAL2);

    $options = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->json('enrollment.options');

    $this->postJson(route('keyring.authenticators.confirm', 'passkey'), ['credential' => new VirtualAuthenticator(origin: 'https://evil.example')->register($options)])
        ->assertUnprocessable();
    $this->postJson(route('keyring.authenticators.confirm', 'passkey'), ['credential' => $key->register($options)])
        ->assertUnprocessable();

    expect(Authenticator::where('factor', 'passkey')->exists())->toBeFalse();

    $options = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->json('enrollment.options');
    $this->postJson(route('keyring.authenticators.confirm', 'passkey'), ['credential' => $key->register($options)])
        ->assertOk();
});

it('checks an assertion against the stored count, not a copy read before another finished', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $ceremonies = app(Ceremonies::class);
    $options = $ceremonies->requestOptions([], 'required');

    // Both requests read the row before either wrote to it.
    $first = Authenticator::where('factor', 'passkey')->sole();
    $second = Authenticator::where('factor', 'passkey')->sole();

    $older = $key->assert($ceremonies->toBrowser($options));
    $newer = $key->assert($ceremonies->toBrowser($options));

    $verify = function (Authenticator $authenticator, array $credential) use ($ceremonies, $options) {
        $attempt = Attempt::start(Purpose::Login, $this->user);
        $attempt->put('passkey', 'options', $ceremonies->toJson($options));

        return Keyring::factor('passkey')->verify($attempt, $authenticator, Request::create('/', 'POST', ['credential' => $credential]));
    };

    expect($verify($first, $newer))->not->toBeNull()
        ->and($verify($second, $older))->toBeNull();

    $stored = Authenticator::where('factor', 'passkey')->sole();

    expect($stored->sign_count)->toBe($first->sign_count)
        ->and($ceremonies->fromJson($stored->public_key, CredentialRecord::class)->counter)->toBe($first->sign_count);
});

it('only offers and accepts eligible keys on a device-bound challenge', function () {
    $synced = new VirtualAuthenticator(synced: true);
    $bound = new VirtualAuthenticator(synced: false);
    enroll('passkey', $synced, 'Synced');
    enroll('passkey', $bound, 'Bound');

    $syncedRow = $this->user->keyring->refresh()->of('passkey')->firstWhere('name', 'Synced');
    $boundRow = $this->user->keyring->of('passkey')->firstWhere('name', 'Bound');

    $attempt = Attempt::start(Purpose::Confirm, $this->user, requirement: Requirement::aal2()->deviceBound());
    $challenge = Keyring::factor('passkey')->challenge($attempt, $boundRow);

    expect(array_column($challenge['options']['allowCredentials'], 'id'))->toBe([$boundRow->credential_id]);

    // Answering the challenge with the ineligible synced passkey is refused.
    $response = Keyring::factor('passkey')->verify(
        $attempt,
        $boundRow,
        Request::create('/', 'POST', ['credential' => $synced->assert($challenge['options'])]),
    );

    expect($response)->toBeNull();
});

it('skips unconfirmed, unreadable or empty-handle rows when looking up a user handle', function () {
    // An older unconfirmed row and a corrupt row must not mask the valid handle.
    Authenticator::factory()->passkey()->unconfirmed()->for($this->user, 'authenticatable')->create([
        'public_key' => json_encode(['userHandle' => Base64UrlSafe::encodeUnpadded('unconfirmed-handle')]),
        'created_at' => now()->subDays(3),
    ]);
    Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create([
        'public_key' => '{not-valid-json',
        'created_at' => now()->subDays(2),
    ]);
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);
    $expected = app(Ceremonies::class)->record($this->user->keyring->refresh()->of('passkey')->last()->public_key)->userHandle;

    expect(app(Ceremonies::class)->userHandle($this->user))->toBe($expected);
});

it('rejects invalid custom webauthn factor keys', function (string $key) {
    expect(fn () => WebAuthn::passkeys()->as($key))->toThrow(InvalidArgumentException::class);
})->with(['challenge', 'work_passkey', 'WorkKey', '']);

it('keeps a bounded window of usernameless login options so multiple tabs do not clobber each other', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $issued = [];
    for ($i = 0; $i < 6; $i++) {
        $issued[] = $this->getJson(route('keyring.login.options', 'passkey'))->assertOk()->json('options');
    }

    // The 1st challenge was evicted once the 6th arrived (window holds 5).
    $this->postJson(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($issued[0])])
        ->assertUnprocessable();

    // The 2nd challenge is still valid even after 4 newer ones were issued, and
    // answering it only spends that entry while keeping the others intact.
    $this->postJson(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($issued[1])])
        ->assertOk();
    $this->assertAuthenticatedAs($this->user);

    // Replaying the spent 2nd challenge is refused.
    $this->post('/logout');
    $this->postJson(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($issued[1])])
        ->assertUnprocessable();
});

it('still accepts usernameless login options stored in the legacy single-slot session format', function () {
    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $ceremonies = app(Ceremonies::class);
    $options = $ceremonies->requestOptions([], 'required');
    $browser = $ceremonies->toBrowser($options);

    $this->withSession([
        'keyring.webauthn.login.passkey' => [
            'options' => $ceremonies->toJson($options),
            'expires_at' => now()->addMinutes(5)->getTimestamp(),
        ],
    ]);

    $this->postJson(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($browser)])
        ->assertOk();
    $this->assertAuthenticatedAs($this->user);
});

it('does not overwrite the previous url when login options are fetched without X-Requested-With', function () {
    $this->get('/login');
    $before = session()->previousUrl();

    // Plain fetch() sends Accept: application/json without X-Requested-With.
    $this->get(route('keyring.login.options', 'passkey'), ['Accept' => 'application/json'])
        ->assertOk();

    expect(session()->previousUrl())->toBe($before);
});

it('falls back to the username for displayName when the user name is blank', function () {
    $this->user->forceFill(['name' => ''])->save();
    provedEveryKey();

    $options = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])
        ->assertOk()
        ->json('enrollment.options');

    expect($options['user']['displayName'])->toBe($this->user->email);
});

it('treats a malformed assertion payload that triggers TypeError as a refusal rather than reporting it', function () {
    Exceptions::fake();

    $key = new VirtualAuthenticator;
    enroll('passkey', $key);

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->assertOk()->json('options');
    $credential = $key->assert($options);
    // Non-string response field causes deserialization to raise TypeError in strict PHP.
    $credential['response']['userHandle'] = ['not', 'a', 'string'];

    $this->postJson(route('keyring.login.factor', 'passkey'), ['credential' => $credential])
        ->assertUnprocessable();

    // Valid JSON missing clientDataJSON also fails cleanly without reporting.
    $this->getJson(route('keyring.login.options', 'passkey'))->assertOk();
    $this->postJson(route('keyring.login.factor', 'passkey'), ['credential' => ['response' => []]])
        ->assertUnprocessable();

    Exceptions::assertNothingReported();
});

it('locks the session on the proof-options route', function () {
    $route = Route::getRoutes()->getByName('keyring.authenticators.proof-options');

    expect($route)->not->toBeNull()
        ->and($route->locksFor())->not->toBeNull();
});
