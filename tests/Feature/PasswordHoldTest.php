<?php

declare(strict_types=1);

use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Keyring\Changes\PasswordChanges;
use Keyring\Changes\PasswordHolds;
use Keyring\Enums\Assurance;
use Keyring\Enums\Severity;
use Keyring\Events\PasswordChanged;
use Keyring\Events\PasswordChangeRequired;
use Keyring\Events\RiskAssessed;
use Keyring\Exceptions\MissingMigration;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password as PasswordFactor;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\SingleSignOn;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Login\Requirement;
use Keyring\Models\Authenticator;
use Keyring\Models\PasswordHold;
use Keyring\Models\SignInChange;
use Keyring\Risk\Action;
use Keyring\Risk\Assessment;
use Keyring\Risk\Checkpoint;
use Keyring\Risk\Finding;
use Keyring\Risk\Risk;
use Keyring\Risk\Signals\BreachedPassword;
use Keyring\Risk\Signals\Signal;
use Keyring\Sso\Providers\GoogleProvider;
use Keyring\Testing\FakeIdentityProvider;
use Keyring\Testing\VirtualAuthenticator;
use Keyring\Tests\Fixtures\User;

// NIST SP 800-63B-4, Sec. 3.1.1.2: no periodic changes, and a forced one
// when there's evidence the password was compromised.

/**
 * Finds the password everyone signs in with here in a breach.
 */
class PasswordSeenInBreach extends Signal
{
    public function assess(Assessment $assessment): ?Finding
    {
        return new Finding('breached_password', 40, 'The password appears in a known data breach.');
    }

    public function checkpoints(): array
    {
        return [Checkpoint::Login];
    }
}

beforeEach(function () {
    Route::middleware(['web', 'auth'])->group(function () {
        Route::get('/home', fn () => 'home');
        Route::get('/settings/password', fn () => 'choose a new password');
        Route::post('/settings/password', fn () => 'saved');
    });

    config(['keyring.password_change_url' => '/settings/password']);

    $this->user = taylor();
});

function signInWithPassword(string $password = 'password'): void
{
    test()->post('/login', ['email' => 'taylor@example.com', 'password' => $password])->assertRedirect('/dashboard');
}

function chooseNewPassword(string $current = 'password', string $new = 'a much longer passphrase'): void
{
    test()->putJson(route('user-password.update'), [
        'current_password' => $current,
        'password' => $new,
        'password_confirmation' => $new,
    ])->assertOk();
}

/**
 * Take away the held password, the user themselves with a passkey to sign in
 * with instead ('remove'), or an operator ('forceRemove'), and sign out.
 */
function removeHeldPassword(User $user, string $how): void
{
    if ($how === 'forceRemove') {
        expect(app(PasswordChanges::class)->forceRemove($user->fresh()))->toBeTrue();
    } else {
        Keyring::factors([PasswordFactor::class, WebAuthn::passkeys(), Totp::class, RecoveryCodes::class]);
        $passkey = Authenticator::factory()->passkey()->established()->for($user, 'authenticatable')->create();

        test()->actingAs($user->fresh())->verifiedWith($passkey)
            ->deleteJson(route('user-password.destroy'), ['current_password' => 'the leaked passphrase'])
            ->assertOk();
        test()->post('/logout');
        test()->flushSession();
    }

    expect($user->fresh()->password)->toBeNull();
}

// Otherwise each page sends them to the other: the enrollment page is held,
// and the change-password page asks for a second factor first.
it('lets a held user with no second factor reach the change-password page behind keyring.enrolled', function () {
    Route::middleware(['web', 'auth', 'keyring.enrolled'])->group(function () {
        Route::get('/account/password', fn () => 'choose a new password');
        Route::get('/account/security', fn () => 'add a second factor');
        Route::get('/account/billing', fn () => 'billing')->name('billing');
    });

    config([
        'keyring.password_change_url' => '/account/password',
        'keyring.password_change_except' => ['billing'],
        'keyring.enrollment_url' => '/account/security',
    ]);

    signInWithPassword();
    Keyring::requirePasswordChange($this->user);

    $this->get('/account/security')->assertRedirect('/account/password');
    $this->get('/account/password')->assertOk()->assertSee('choose a new password');

    // Only the change-password page: a route the hold lets through still
    // asks for a second factor.
    $this->get('/account/billing')->assertRedirect('/account/security');

    // Once they've chosen one, the page asks for a second factor again.
    chooseNewPassword();

    $this->get('/account/password')->assertRedirect('/account/security');
});

it('holds a user on the change-password page until they choose a new password', function () {
    Event::fake([PasswordChangeRequired::class]);
    signInWithPassword();
    $this->get('/home')->assertOk();

    expect(Keyring::requirePasswordChange($this->user, 'Found in the March breach.'))->toBeTrue()
        ->and(Keyring::requiresPasswordChange($this->user))->toBeTrue()
        ->and(app(PasswordHolds::class)->reason($this->user))->toBe('Found in the March breach.');
    Event::assertDispatched(PasswordChangeRequired::class, fn (PasswordChangeRequired $event) => $event->user->is($this->user) && $event->reason === 'Found in the March breach.');

    // Placed from here, so this session hears of it straight away.
    $this->get('/home')->assertRedirect('/settings/password')->assertSessionHas('status', 'change-password');
    $this->getJson('/home')->assertForbidden()->assertJson(['status' => 'change-password', 'redirect' => '/settings/password']);

    // The page itself, the confirmation changing a password takes, and
    // signing out stay open. Nothing else does.
    $this->get('/settings/password')->assertOk()->assertSee('choose a new password');
    $this->post('/settings/password')->assertOk();
    $this->inertia()->get(route('keyring.confirm.challenge'))->assertOk()->assertJsonPath('component', 'auth/confirm');
    $this->flushHeaders();
    $this->postJson(route('keyring.authenticators.store', 'totp'))->assertForbidden();

    chooseNewPassword();

    // Lifted, and kept a while for the password it was placed over.
    expect(Keyring::requiresPasswordChange($this->user))->toBeFalse()
        ->and(PasswordHold::query()->sole()->lifted_at)->not->toBeNull();
    $this->get('/home')->assertOk();
});

it('lets a held user reach the routes the app excepts', function () {
    Route::middleware(['web', 'auth'])->group(function () {
        Route::get('/api/me', fn () => ['id' => auth()->id()])->name('api.me');
        Route::get('/api/billing', fn () => 'billing')->name('api.billing');
    });
    config(['keyring.password_change_except' => ['api.me']]);
    signInWithPassword();
    Keyring::requirePasswordChange($this->user);

    $this->getJson('/api/me')->assertOk()->assertJson(['id' => $this->user->id]);
    $this->getJson('/api/billing')->assertForbidden()->assertJson(['status' => 'change-password']);
    $this->get('/home')->assertRedirect('/settings/password');
});

it('lets a held user reach the routes the app excepts with a wildcard', function () {
    Route::middleware(['web', 'auth'])->group(function () {
        Route::get('/api/me', fn () => ['id' => auth()->id()])->name('api.me');
        Route::get('/billing', fn () => 'billing')->name('billing');
    });
    config(['keyring.password_change_except' => ['api.*']]);
    signInWithPassword();
    Keyring::requirePasswordChange($this->user);

    $this->getJson('/api/me')->assertOk()->assertJson(['id' => $this->user->id]);
    $this->getJson('/billing')->assertForbidden()->assertJson(['status' => 'change-password']);
});

describe('with a link at an identity provider', function () {
    beforeEach(function () {
        Http::preventStrayRequests();
        Keyring::factors([PasswordFactor::class, Totp::class, RecoveryCodes::class, SingleSignOn::class]);
        $this->google = FakeIdentityProvider::google()->register('google', ['freshness' => 'reauthenticate']);
        reloadRoutes();

        // The page to change the password on is one that needs a recent
        // verification, so a held user is sent to confirm first.
        Route::middleware(['web', 'auth', 'keyring.fresh:15m'])->get('/settings/password', fn () => 'choose a new password');
        Route::middleware(['web', 'auth'])->get('/home', fn () => 'home');
        $this->link = Authenticator::factory()->sso('google', '42', GoogleProvider::ISSUER)->for($this->user, 'authenticatable')->create();
        $this->google->signIn(['sub' => '42']);

        signInWithPassword();
    });

    it('lets a held user confirm at the provider the confirm page offers', function () {
        Keyring::requirePasswordChange($this->user);
        $this->travel(1)->hour();

        $this->get('/settings/password')->assertRedirect(route('keyring.confirm.challenge'));

        $url = $this->get(route('keyring.sso.confirm', ['authenticator' => $this->link->id]))->assertRedirect()->headers->get('Location');

        $this->get($this->google->approve($url))->assertRedirect('http://localhost/settings/password');
        $this->get('/settings/password')->assertOk()->assertSee('choose a new password');
        $this->get('/home')->assertRedirect('/settings/password');
    });

    it('answers a held user\'s late or reused confirm callback as the confirm page would', function () {
        Keyring::requirePasswordChange($this->user);
        $this->travel(1)->hour();

        $this->get('/settings/password')->assertRedirect(route('keyring.confirm.challenge'));

        $late = $this->google->approve($this->get(route('keyring.sso.confirm', ['authenticator' => $this->link->id]))->headers->get('Location'));
        $this->travel(11)->minutes();

        $this->getJson($late)->assertUnprocessable()->assertJsonValidationErrors(['email' => __('keyring::keyring.expired')]);

        // One that was used already, while the confirm is still in progress.
        $this->get('/settings/password')->assertRedirect(route('keyring.confirm.challenge'));
        $used = $this->google->approve($this->get(route('keyring.sso.confirm', ['authenticator' => $this->link->id]))->headers->get('Location'));
        $this->google->signIn(['sub' => '43']);
        $this->get($used)->assertRedirect(route('keyring.confirm.challenge'));

        $this->getJson($used)->assertUnprocessable()->assertJsonValidationErrors(['email' => __('keyring::keyring.expired')]);
        $this->get($late)->assertRedirect(route('keyring.confirm.challenge'))->assertSessionHasErrors(['email' => __('keyring::keyring.expired')]);
        $this->get('/home')->assertRedirect('/settings/password');
    });

    it('holds a callback for a link, and one this browser has no request for', function () {
        // Started just before the hold.
        $url = $this->postJson(route('keyring.authenticators.store', 'sso'), ['provider' => 'google', 'password' => 'password'])->assertOk()->json('enrollment.url');
        Keyring::requirePasswordChange($this->user);

        $this->getJson($this->google->signIn(['sub' => '43'])->approve($url))->assertForbidden()->assertJson(['status' => 'change-password']);
        $this->getJson(route('keyring.sso.callback', ['provider' => 'google', 'state' => 'nope', 'code' => 'x']))->assertForbidden()->assertJson(['status' => 'change-password']);
        $this->getJson(route('keyring.sso.callback', ['provider' => 'google']))->assertForbidden()->assertJson(['status' => 'change-password']);

        expect(Authenticator::query()->where('factor', 'sso')->count())->toBe(1);
    });

    it('holds a callback for a link while a confirm is in progress, live or expired', function () {
        $start = fn () => $this->postJson(route('keyring.authenticators.store', 'sso'), ['provider' => 'google', 'password' => 'password'])->assertOk()->json('enrollment.url');
        $live = $start();
        $expired = $start();
        Keyring::requirePasswordChange($this->user);

        $this->get(route('keyring.sso.confirm', ['authenticator' => $this->link->id]))->assertRedirect();

        $this->google->signIn(['sub' => '43']);
        $this->getJson($this->google->approve($live))->assertForbidden()->assertJson(['status' => 'change-password']);

        $this->travel(11)->minutes();
        $this->getJson($this->google->approve($expired))->assertForbidden()->assertJson(['status' => 'change-password']);

        expect(Authenticator::query()->where('factor', 'sso')->count())->toBe(1);
    });
});

// A config cached before the option existed has no key at all, so the
// middleware in every web request mustn't fall over on it.
it('holds a user on every route when the excepted routes aren\'t a list', function (mixed $except) {
    Route::middleware(['web', 'auth'])->get('/api/me', fn () => ['id' => auth()->id()])->name('api.me');
    config(['keyring.password_change_except' => $except]);
    signInWithPassword();
    Keyring::requirePasswordChange($this->user);

    $this->getJson('/api/me')->assertForbidden()->assertJson(['status' => 'change-password']);
    $this->get('/home')->assertRedirect('/settings/password');
    $this->get('/settings/password')->assertOk();
})->with([
    'null' => [null],
    'a string' => ['api.me'],
]);

it('lets a held user reach the excepted routes however the list is keyed', function (array $except) {
    Route::middleware(['web', 'auth'])->get('/api/me', fn () => ['id' => auth()->id()])->name('api.me');
    Route::middleware(['web', 'auth'])->get('/billing', fn () => 'billing')->name('billing');
    config(['keyring.password_change_except' => $except]);
    signInWithPassword();
    Keyring::requirePasswordChange($this->user);

    $this->getJson('/api/me')->assertOk()->assertJson(['id' => $this->user->id]);
    $this->getJson('/billing')->assertForbidden()->assertJson(['status' => 'change-password']);
})->with([
    'gaps in the keys' => [array_filter([null, 'api.me'])],
    'keyed' => [['me' => 'api.me']],
    'entries that aren\'t route names' => [[null, '', 42, ['billing'], 'api.me', false]],
]);

// A new hash of the same password is a different string, so the hash
// changing says nothing about the password.
it('keeps the hold when the password they were held for is saved again as the new one', function () {
    Event::fake([PasswordChanged::class]);
    $this->user->forceFill(['password' => Hash::make('a much longer passphrase 1')])->saveQuietly();
    Keyring::requirePasswordChange($this->user);
    signInWithPassword('a much longer passphrase 1');

    $this->putJson(route('user-password.update'), [
        'current_password' => 'a much longer passphrase 1',
        'password' => 'a much longer passphrase 1',
        'password_confirmation' => 'a much longer passphrase 1',
    ])->assertUnprocessable()->assertJsonValidationErrors(['password' => __('keyring::keyring.password_unchanged')]);

    expect(Keyring::requiresPasswordChange($this->user))->toBeTrue();
    Event::assertNotDispatched(PasswordChanged::class);
    $this->get('/home')->assertRedirect('/settings/password');

    chooseNewPassword('a much longer passphrase 1', 'another passphrase altogether');

    expect(Keyring::requiresPasswordChange($this->user))->toBeFalse();
    Event::assertDispatchedTimes(PasswordChanged::class, 1);
});

it('keeps the hold through a reset to the same password, without telling the link\'s holder it was the same', function () {
    $this->user->forceFill(['password' => Hash::make('a much longer passphrase 1')])->saveQuietly();
    Keyring::requirePasswordChange($this->user);

    $reset = fn (string $password) => $this->post(route('password.update'), [
        'token' => Password::broker()->createToken($this->user),
        'email' => 'taylor@example.com',
        'password' => $password,
        'password_confirmation' => $password,
    ]);

    // Answered like any reset: whoever holds the link learns nothing of the
    // password it replaced.
    $reset('a much longer passphrase 1')->assertSessionHasNoErrors()->assertRedirect(route('login'));

    expect(Keyring::requiresPasswordChange($this->user))->toBeTrue();

    $this->travel(2)->minutes();
    $reset('another passphrase altogether')->assertSessionHasNoErrors();

    expect(Keyring::requiresPasswordChange($this->user))->toBeFalse();
});

// Nothing to be the same as: the field is only checked for an account that
// has a password, so what it holds proves nothing for one that hasn't.
it('sets a first password for an account that had none, whatever the current password field holds', function () {
    Event::fake([PasswordChanged::class]);
    $this->user->forceFill(['password' => null])->saveQuietly();
    $passkey = Authenticator::factory()->passkey()->established()->for($this->user, 'authenticatable')->create();

    $this->actingAs($this->user->fresh())->verifiedWith($passkey)->putJson(route('user-password.update'), [
        'current_password' => 'a much longer passphrase 1',
        'password' => 'a much longer passphrase 1',
        'password_confirmation' => 'a much longer passphrase 1',
    ])->assertOk();

    expect(Hash::check('a much longer passphrase 1', $this->user->fresh()->password))->toBeTrue();
    Event::assertDispatchedTimes(PasswordChanged::class, 1);
});

// The hasher throws for a stored value it won't check, and by then the new
// password is saved: the reset has to finish, sessions, link and all.
it('finishes a reset for an account whose stored password is not a hash the app checks', function (string $stored) {
    config(['hashing.bcrypt.verify' => true]);
    DB::table('users')->where('id', $this->user->id)->update(['password' => $stored]);
    Keyring::requirePasswordChange($this->user->fresh());
    $token = Password::broker()->createToken($this->user);

    $this->post(route('password.update'), [
        'token' => $token,
        'email' => 'taylor@example.com',
        'password' => 'a much longer passphrase',
        'password_confirmation' => 'a much longer passphrase',
    ])->assertSessionHasNoErrors()->assertRedirect(route('login'));

    expect(Hash::check('a much longer passphrase', $this->user->fresh()->password))->toBeTrue()
        ->and(Password::broker()->tokenExists($this->user->fresh(), $token))->toBeFalse()
        ->and(Keyring::requiresPasswordChange($this->user))->toBeFalse();
})->with([
    'an imported md5' => [md5('password')],
    'another algorithm\'s hash' => [password_hash('password', PASSWORD_ARGON2ID)],
    'a placeholder' => ['!'],
]);

it('holds one hold per user however often evidence turns up', function () {
    Event::fake([PasswordChangeRequired::class]);

    Keyring::requirePasswordChange($this->user);
    Keyring::requirePasswordChange($this->user, 'Again.');

    expect(PasswordHold::query()->count())->toBe(1);
    Event::assertDispatchedTimes(PasswordChangeRequired::class, 1);
});

it('still holds them after signing out and in again', function () {
    Keyring::requirePasswordChange($this->user);

    signInWithPassword();
    $this->get('/home')->assertRedirect('/settings/password');

    $this->post('/logout');
    $this->flushSession();

    signInWithPassword();
    $this->get('/home')->assertRedirect('/settings/password');
});

it('reaches a session that was already signed in within a minute', function () {
    signInWithPassword();
    $this->get('/home')->assertOk();

    // From somewhere else: a support tool, a job that read a breach list.
    PasswordHold::query()->forceCreate(['authenticatable_type' => $this->user->getMorphClass(), 'authenticatable_id' => $this->user->id]);

    $this->travel(61)->seconds();
    $this->get('/home')->assertRedirect('/settings/password');
});

it('lets them go once the password is reset by email', function () {
    Keyring::requirePasswordChange($this->user);

    $this->post(route('password.update'), [
        'token' => Password::broker()->createToken($this->user),
        'email' => 'taylor@example.com',
        'password' => 'a much longer passphrase',
        'password_confirmation' => 'a much longer passphrase',
    ])->assertSessionHasNoErrors();

    expect(Keyring::requiresPasswordChange($this->user))->toBeFalse();

    signInWithPassword('a much longer passphrase');
    $this->get('/home')->assertOk();
});

it('can be called off without a new password', function () {
    Keyring::requirePasswordChange($this->user);
    Keyring::cancelPasswordChange($this->user);

    expect(PasswordHold::query()->exists())->toBeFalse();
    signInWithPassword();
    $this->get('/home')->assertOk();
});

describe('the password a hold was placed over', function () {
    beforeEach(function () {
        $this->user->forceFill(['password' => Hash::make('the leaked passphrase')])->saveQuietly();
        Keyring::requirePasswordChange($this->user);
    });

    it('is refused on a change back to it after a stopgap, before the action saves it', function () {
        Event::fake([PasswordChanged::class]);
        signInWithPassword('the leaked passphrase');
        chooseNewPassword('the leaked passphrase', 'a stopgap passphrase');

        expect(Keyring::requiresPasswordChange($this->user))->toBeFalse();

        $this->putJson(route('user-password.update'), [
            'current_password' => 'a stopgap passphrase',
            'password' => 'the leaked passphrase',
            'password_confirmation' => 'the leaked passphrase',
        ])->assertUnprocessable()->assertJsonValidationErrors(['password' => __('keyring::keyring.password_held')]);

        expect(Hash::check('a stopgap passphrase', $this->user->fresh()->password))->toBeTrue();
        Event::assertDispatchedTimes(PasswordChanged::class, 1);

        // Anything else is a new password.
        chooseNewPassword('a stopgap passphrase', 'another passphrase altogether');

        expect(Hash::check('another passphrase altogether', $this->user->fresh()->password))->toBeTrue();
    });

    it('holds the account again on a reset back to it, answered like any other', function (string $stopgap) {
        $reset = fn (string $password) => $this->post(route('password.update'), [
            'token' => Password::broker()->createToken($this->user),
            'email' => 'taylor@example.com',
            'password' => $password,
            'password_confirmation' => $password,
        ]);

        if ($stopgap === 'change') {
            signInWithPassword('the leaked passphrase');
            chooseNewPassword('the leaked passphrase', 'a stopgap passphrase');
            $this->post('/logout');
            $this->flushSession();
        } elseif ($stopgap === 'reset') {
            $reset('a stopgap passphrase')->assertSessionHasNoErrors();
        } else {
            removeHeldPassword($this->user, $stopgap);
        }

        expect(Keyring::requiresPasswordChange($this->user))->toBeFalse();

        Event::fake([PasswordChangeRequired::class]);
        $this->travel(2)->minutes();
        $reset('the leaked passphrase')->assertSessionHasNoErrors()->assertRedirect(route('login'));

        expect(Keyring::requiresPasswordChange($this->user->fresh()))->toBeTrue()
            ->and(PasswordHold::query()->count())->toBe(1);
        Event::assertDispatchedTimes(PasswordChangeRequired::class, 1);

        // A user with a passkey is asked for it after the password.
        $stopgap === 'remove'
            ? $this->actingAs($this->user->fresh())
            : signInWithPassword('the leaked passphrase');
        $this->get('/home')->assertRedirect('/settings/password');
    })->with([
        'after a change' => 'change',
        'after a reset' => 'reset',
        'after the user removes it' => 'remove',
        'after a forced removal' => 'forceRemove',
    ]);

    it('is refused when a user who removed their password sets it again', function (string $removal) {
        removeHeldPassword($this->user, $removal);
        $passkey = $this->user->authenticators()->first() ?? Authenticator::factory()->passkey()->established()->for($this->user, 'authenticatable')->create();

        $this->actingAs($this->user->fresh())->verifiedWith($passkey)->putJson(route('user-password.update'), [
            'password' => 'the leaked passphrase',
            'password_confirmation' => 'the leaked passphrase',
        ])->assertUnprocessable()->assertJsonValidationErrors(['password' => __('keyring::keyring.password_held')]);

        expect($this->user->fresh()->password)->toBeNull();
    })->with(['the user removes it' => 'remove', 'forced' => 'forceRemove']);

    it('stays lifted on a reset to another password after a removal', function (string $removal) {
        removeHeldPassword($this->user, $removal);

        Event::fake([PasswordChangeRequired::class]);
        $this->post(route('password.update'), [
            'token' => Password::broker()->createToken($this->user),
            'email' => 'taylor@example.com',
            'password' => 'a new passphrase altogether',
            'password_confirmation' => 'a new passphrase altogether',
        ])->assertSessionHasNoErrors()->assertRedirect(route('login'));

        expect(Keyring::requiresPasswordChange($this->user->fresh()))->toBeFalse();
        Event::assertNotDispatched(PasswordChangeRequired::class);

        $removal === 'remove'
            ? $this->actingAs($this->user->fresh())
            : signInWithPassword('a new passphrase altogether');
        $this->get('/home')->assertOk();
    })->with(['the user removes it' => 'remove', 'forced' => 'forceRemove']);

    it('is let through once the lifted hold is old enough to be pruned, and pruned', function () {
        signInWithPassword('the leaked passphrase');
        chooseNewPassword('the leaked passphrase', 'a stopgap passphrase');

        $this->travel(PasswordHold::KEEP_LIFTED_FOR - 1)->days();
        $this->artisan('keyring:prune')->assertSuccessful();

        expect(PasswordHold::query()->exists())->toBeTrue();

        $this->travel(2)->days();
        $this->artisan('keyring:prune')->assertSuccessful();

        expect(PasswordHold::query()->exists())->toBeFalse();

        $this->flushSession();
        $this->actingAs($this->user->fresh())->freshAt(now())->putJson(route('user-password.update'), [
            'current_password' => 'a stopgap passphrase',
            'password' => 'the leaked passphrase',
            'password_confirmation' => 'the leaked passphrase',
        ])->assertOk();
    });

    it('stops being refused when the lifted hold is old enough, before it\'s pruned', function () {
        signInWithPassword('the leaked passphrase');
        chooseNewPassword('the leaked passphrase', 'a stopgap passphrase');

        $this->travel(PasswordHold::KEEP_LIFTED_FOR + 1)->days();

        $this->flushSession();
        $this->actingAs($this->user->fresh())->freshAt(now())->putJson(route('user-password.update'), [
            'current_password' => 'a stopgap passphrase',
            'password' => 'the leaked passphrase',
            'password_confirmation' => 'the leaked passphrase',
        ])->assertOk();
    });

    it('can be held again once lifted, over the password the account has now', function () {
        signInWithPassword('the leaked passphrase');
        chooseNewPassword('the leaked passphrase', 'a stopgap passphrase');
        Event::fake([PasswordChangeRequired::class]);

        expect(Keyring::requirePasswordChange($this->user->fresh(), 'Leaked again.'))->toBeTrue()
            ->and(Keyring::requiresPasswordChange($this->user))->toBeTrue()
            ->and(app(PasswordHolds::class)->reason($this->user))->toBe('Leaked again.')
            ->and(PasswordHold::query()->count())->toBe(1);
        Event::assertDispatchedTimes(PasswordChangeRequired::class, 1);
        $this->get('/home')->assertRedirect('/settings/password');

        // Held over the stopgap now, so that's the one refused.
        $this->putJson(route('user-password.update'), [
            'current_password' => 'a stopgap passphrase',
            'password' => 'a stopgap passphrase',
            'password_confirmation' => 'a stopgap passphrase',
        ])->assertUnprocessable()->assertJsonValidationErrors(['password' => __('keyring::keyring.password_unchanged')]);
    });

    it('is forgotten when the hold is called off', function () {
        signInWithPassword('the leaked passphrase');
        chooseNewPassword('the leaked passphrase', 'a stopgap passphrase');
        Keyring::cancelPasswordChange($this->user);

        expect(PasswordHold::query()->exists())->toBeFalse();
        chooseNewPassword('a stopgap passphrase', 'the leaked passphrase');
    });

    it('is the current password, refused as unchanged, while the hold is in force', function () {
        signInWithPassword('the leaked passphrase');

        $this->putJson(route('user-password.update'), [
            'current_password' => 'the leaked passphrase',
            'password' => 'the leaked passphrase',
            'password_confirmation' => 'the leaked passphrase',
        ])->assertUnprocessable()->assertJsonValidationErrors(['password' => __('keyring::keyring.password_unchanged')]);
    });

    // Holds placed before they kept a password have none: the password the
    // account had while one was in force is the held one, kept as it lifts.
    it('is kept from the change that lifts a hold placed without it', function () {
        PasswordHold::query()->update(['password' => null]);
        signInWithPassword('the leaked passphrase');
        chooseNewPassword('the leaked passphrase', 'a stopgap passphrase');

        $this->putJson(route('user-password.update'), [
            'current_password' => 'a stopgap passphrase',
            'password' => 'the leaked passphrase',
            'password_confirmation' => 'the leaked passphrase',
        ])->assertUnprocessable()->assertJsonValidationErrors(['password' => __('keyring::keyring.password_held')]);

        expect(Hash::check('a stopgap passphrase', $this->user->fresh()->password))->toBeTrue();
    });

    // A hash can't be checked against another hash, so code of the app's
    // own that leaves out new: isn't stopped.
    it('isn\'t caught by a change that isn\'t given the new password', function () {
        signInWithPassword('the leaked passphrase');
        chooseNewPassword('the leaked passphrase', 'a stopgap passphrase');
        $user = $this->user->fresh();

        app(PasswordChanges::class)->change($user, fn () => $user->forceFill(['password' => Hash::make('the leaked passphrase')])->save(), currentSession: null, current: 'a stopgap passphrase');

        expect(Hash::check('the leaked passphrase', $user->fresh()->password))->toBeTrue();
    });

    it('is never shown with the hold', function () {
        expect(PasswordHold::query()->sole()->toArray())->not->toHaveKey('password');
    });
});

it('never holds an account that has no password to change', function () {
    $this->user->forceFill(['password' => null])->saveQuietly();
    Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create();

    expect(Keyring::requirePasswordChange($this->user))->toBeFalse()
        ->and(PasswordHold::query()->exists())->toBeFalse();

    // Nor one whose password was taken away after it was held.
    PasswordHold::query()->forceCreate(['authenticatable_type' => $this->user->getMorphClass(), 'authenticatable_id' => $this->user->id]);

    expect(Keyring::requiresPasswordChange($this->user))->toBeFalse();
    $this->actingAs($this->user)->withAssurance(Assurance::AAL2)->get('/home')->assertOk();
});

it('answers 403 when the app has no page to send them to', function () {
    config(['keyring.password_change_url' => null]);
    Keyring::requirePasswordChange($this->user);
    signInWithPassword();

    $this->get('/home')->assertForbidden();
    $this->getJson('/home')->assertForbidden()->assertJsonPath('status', 'change-password');

    chooseNewPassword();
    $this->get('/home')->assertOk();
});

it('leaves guests and everyone else alone', function () {
    Keyring::requirePasswordChange($this->user);
    $other = taylor(['email' => 'abigail@example.com']);

    $this->get('/home')->assertRedirect('/login');
    $this->actingAs($other)->get('/home')->assertOk();
});

it('goes with the user when they are deleted', function () {
    Keyring::requirePasswordChange($this->user);

    $this->user->delete();

    expect(PasswordHold::query()->exists())->toBeFalse();
});

describe('as a risk response', function () {
    beforeEach(function () {
        Keyring::risk()->signals([PasswordSeenInBreach::class]);
    });

    it('lets the sign in through and holds the user for a new password', function () {
        Event::fake([RiskAssessed::class]);
        Keyring::risk()->respond(fn () => Action::allow()->requirePasswordChange());

        signInWithPassword();

        expect(app(PasswordHolds::class)->reason($this->user))->toBe('breached_password');
        Event::assertDispatched(RiskAssessed::class, fn (RiskAssessed $event) => $event->action->name() === 'password_change');

        $this->get('/home')->assertRedirect('/settings/password');

        chooseNewPassword();
        $this->get('/home')->assertOk();
    });

    it('holds the owner even when the sign in that showed the evidence was refused', function () {
        Keyring::risk()->respond(fn (Risk $risk) => $risk->isElevated() ? Action::deny()->requirePasswordChange() : Action::allow());

        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertSessionHasErrors('email');
        $this->assertGuest();

        expect(Keyring::requiresPasswordChange($this->user))->toBeTrue();

        Keyring::risk()->signals([]);
        signInWithPassword();
        $this->get('/home')->assertRedirect('/settings/password');
    });

    it('does nothing to an account that signed in without a password', function () {
        $key = new VirtualAuthenticator;
        $this->actingAs($this->user)->withAssurance(Assurance::AAL2);
        $options = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->assertOk()->json('enrollment.options');
        $this->postJson(route('keyring.authenticators.confirm', 'passkey'), ['credential' => $key->register($options)])->assertOk();
        $this->post('/logout');

        Keyring::risk()->respond(fn () => Action::allow()->requirePasswordChange());
        $this->user->forceFill(['password' => null])->saveQuietly();

        $options = $this->getJson(route('keyring.login.options', 'passkey'))->assertOk()->json('options');
        $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])
            ->assertRedirect('/dashboard');

        $this->assertAuthenticatedAs($this->user);
        expect(PasswordHold::query()->exists())->toBeFalse();
        $this->get('/home')->assertOk();
    });

    describe('by default, when the password just used is found in a breach', function () {
        beforeEach(function () {
            // Have I Been Pwned knows every password.
            $this->app->instance(UncompromisedVerifier::class, new class implements UncompromisedVerifier
            {
                public function verify($data): bool
                {
                    return false;
                }
            });

            Keyring::risk()->signals([BreachedPassword::class]);
        });

        it('holds the user until they choose another, and logs that it did', function () {
            signInWithPassword();

            expect(app(PasswordHolds::class)->reason($this->user))->toBe('breached_password')
                ->and(logEntry('risk_password_change'))
                ->severity->toBe(Severity::Notice)
                ->meta->toMatchArray(['checkpoint' => 'login', 'reasons' => ['The password appears in a known data breach.']]);

            $this->get('/home')->assertRedirect('/settings/password');

            chooseNewPassword();
            $this->get('/home')->assertOk();
        });

        it('does so whatever the finding scores', function () {
            Keyring::risk()->signals([app()->make(BreachedPassword::class, ['score' => 1])]);

            signInWithPassword();

            expect(Keyring::requiresPasswordChange($this->user))->toBeTrue();
        });

        it('still asks for the second factor the level calls for', function () {
            $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
            Keyring::require(Requirement::aal1());

            $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertRedirect(route('keyring.login.challenge'));
            $this->post(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertRedirect('/dashboard');

            $this->get('/home')->assertRedirect('/settings/password');
        });

        it('looks at no password sent along with a sign in that didn\'t use one', function () {
            $key = new VirtualAuthenticator;
            $this->actingAs($this->user)->withAssurance(Assurance::AAL2);
            $options = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->assertOk()->json('enrollment.options');
            $this->postJson(route('keyring.authenticators.confirm', 'passkey'), ['credential' => $key->register($options)])->assertOk();
            $this->post('/logout');

            $options = $this->getJson(route('keyring.login.options', 'passkey'))->assertOk()->json('options');
            $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options), 'password' => 'password'])
                ->assertRedirect('/dashboard');

            $this->assertAuthenticatedAs($this->user);
            expect(Keyring::requiresPasswordChange($this->user))->toBeFalse();
        });

        it('leaves the answer to a responder of the app\'s own', function () {
            Keyring::risk()->respond(fn (Risk $risk) => $risk->isElevated() ? Action::stepUp() : Action::allow());

            signInWithPassword();

            expect(Keyring::requiresPasswordChange($this->user))->toBeFalse();
        });
    });

    it('holds nobody by default for a finding that isn\'t about the password', function () {
        Keyring::risk()->signals([new class extends Signal
        {
            public function assess(Assessment $assessment): Finding
            {
                return new Finding('new_country', 40, 'Signing in from a new country (FR).');
            }
        }]);

        signInWithPassword();

        expect(Keyring::requiresPasswordChange($this->user))->toBeFalse();
    });

    it('says what it does', function () {
        expect(Action::allow()->requirePasswordChange())
            ->changePassword->toBeTrue()
            ->doesSomething()->toBeTrue()
            ->name()->toBe('password_change')
            ->and(Action::deny()->requirePasswordChange()->name())->toBe('denied')
            ->and(Action::allow()->changePassword)->toBeFalse();
    });
});

it('forgets lifted holds when the migration that keeps the held password is rolled back', function () {
    $other = taylor(['email' => 'abigail@example.com']);
    Keyring::requirePasswordChange($this->user);
    Keyring::requirePasswordChange($other);
    app(PasswordHolds::class)->lift($other);

    (require __DIR__.'/../../database/migrations/2026_11_29_000001_add_password_to_keyring_password_holds_table.php')->down();

    expect(PasswordHold::query()->pluck('authenticatable_id')->all())->toBe([$this->user->id]);
});

it('only names the holds migration for a column it adds', function (string $state, string $message, bool $named) {
    $pdo = new PDOException($message);
    $pdo->errorInfo = [$state, 1, $message];
    $error = new QueryException('testing', 'select 1', [], $pdo);

    expect(MissingMigration::lostColumns($error, ['password', 'lifted_at']))->toBe($named);

    if (! $named) {
        expect(fn () => PasswordHold::migrated(fn () => throw $error))->toThrow(fn (QueryException $e) => expect($e)->toBe($error));
    }
})->with([
    'password' => ['HY000', 'SQLSTATE[HY000]: General error: 1 no such column: keyring_password_holds.password', true],
    'lifted_at' => ['42S22', 'SQLSTATE[42S22]: Column not found: 1054 Unknown column \'lifted_at\' in \'where clause\'', true],
    'another column of the table' => ['HY000', 'SQLSTATE[HY000]: General error: 1 no such column: keyring_password_holds.reason', false],
    'another column named like one' => ['42703', 'SQLSTATE[42703]: Undefined column: 7 ERROR:  column "old_password" does not exist', false],
]);

describe('before the migration that keeps the held password', function () {
    beforeEach(function () {
        changeSchema(fn () => (require __DIR__.'/../../database/migrations/2026_11_29_000001_add_password_to_keyring_password_holds_table.php')->down());
    });

    it('says which migration to run, rather than failing with a database error', function () {
        $missing = fn (MissingMigration $e) => expect($e->getMessage())->toContain('add_password_to_keyring_password_holds_table')
            ->and($e->getPrevious())->toBeInstanceOf(QueryException::class);

        expect(fn () => Keyring::requirePasswordChange($this->user))->toThrow($missing)
            ->and(fn () => Keyring::requiresPasswordChange($this->user))->toThrow($missing)
            ->and(fn () => app(PasswordHolds::class)->reason($this->user))->toThrow($missing)
            ->and(fn () => app(PasswordHolds::class)->lift($this->user))->toThrow($missing);

        $this->withoutExceptionHandling();
        expect(fn () => $this->actingAs($this->user)->get('/home'))->toThrow($missing);
    });

    it('prunes everything else before it says so', function () {
        $changes = SignInChange::query()->forceCreate(['authenticatable_type' => $this->user->getMorphClass(), 'authenticatable_id' => $this->user->id]);

        expect(fn () => $this->artisan('keyring:prune')->run())->toThrow(MissingMigration::class)
            ->and(SignInChange::query()->whereKey($changes->getKey())->exists())->toBeFalse();
    });

    it('fails as the database does for anything else', function () {
        changeSchema(fn () => Schema::drop('keyring_password_holds'));

        expect(fn () => Keyring::requiresPasswordChange($this->user))->toThrow(QueryException::class);
    });
});
