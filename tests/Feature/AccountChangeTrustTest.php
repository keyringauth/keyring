<?php

declare(strict_types=1);

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password as PasswordBroker;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Keyring\Changes\AuthenticatorChanges;
use Keyring\Changes\EmailChanges;
use Keyring\Changes\PasswordChanges;
use Keyring\Enums\Assurance;
use Keyring\Enums\EmailConfirmation;
use Keyring\Events\AuthenticatorRemoved;
use Keyring\Exceptions\SignInChangesFrozen;
use Keyring\Facades\Keyring;
use Keyring\Factors\EmailCode;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\SingleSignOn;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Http\Middleware\RequireFreshVerification;
use Keyring\Http\Middleware\RequireOwner;
use Keyring\Login\Verification;
use Keyring\Models\Authenticator;
use Keyring\Models\PendingChange;
use Keyring\Models\SignInChange;
use Keyring\Notifications\ConfirmEmailChange;
use Keyring\Notifications\EmailChangeNotice;
use Keyring\Sessions\SessionAssurance;
use Keyring\Support\ChangesMiddleware;
use Keyring\Testing\FakeIdentityProvider;
use Keyring\Testing\VirtualAuthenticator;
use Keyring\Tests\Fixtures\User;

// What each route asks of an account, by what the account counts on.
// ConfirmingTest has the rule itself, and the contract suite's
// sequences.test.ts what it comes to over HTTP.

beforeEach(function () {
    $this->freezeSecond();
    Keyring::factors([Password::class, WebAuthn::passkeys(), Totp::class, RecoveryCodes::class, SingleSignOn::class]);
    new FakeIdentityProvider()->register('fake');
    reloadRoutes();

    $this->user = taylor(['password' => null]);
    $this->link = Authenticator::factory()->sso('fake')->established()->for($this->user, 'authenticatable')->create();
    $this->new = Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create();
    $this->actingAs($this->user);
});

/**
 * The session proved only these, just now.
 */
function provedOnly(Authenticator ...$authenticators): void
{
    test()->verifiedWith(...$authenticators);
}

it('lets what the account counts on take something new off, and end other sessions', function () {
    provedOnly($this->link);

    $this->deleteJson(route('keyring.sessions.destroy-others'))->assertOk();
    $this->deleteJson(route('keyring.devices.destroy-others'))->assertOk();
    $this->deleteJson(route('keyring.authenticators.destroy', $this->new->id))->assertOk();

    expect($this->new->fresh())->toBeNull();
});

it('lets something new do none of that', function () {
    provedOnly($this->new);

    $this->deleteJson(route('keyring.sessions.destroy-others'))->assertStatus(423);
    $this->deleteJson(route('keyring.devices.destroy-others'))->assertStatus(423);
    $this->deleteJson(route('keyring.authenticators.destroy', $this->new->id))->assertStatus(423);
    $this->deleteJson(route('keyring.authenticators.destroy', $this->link->id))->assertStatus(423);
    $this->postJson(route('keyring.authenticators.store', 'totp'))->assertStatus(423);
});

it('asks for what the account counts on, and for something the user has before anything is added', function () {
    provedOnly($this->new);

    $this->deleteJson(route('keyring.sessions.destroy-others'))->assertStatus(423);
    $this->getJson(route('keyring.confirm.challenge'))->assertJsonPath('props.factor', 'sso')->assertJsonPath('props.alternatives', []);

    provedOnly($this->link);

    $this->postJson(route('keyring.authenticators.store', 'totp'))->assertStatus(423);
    $this->getJson(route('keyring.confirm.challenge'))->assertJsonPath('props.factor', 'sso');

    provedOnly($this->link, $this->new);

    $this->postJson(route('keyring.authenticators.store', 'totp'))->assertOk();
});

it('takes a sign in through a provider that never says when to end something, and never to add', function () {
    config(['keyring.sso.providers.fake.freshness' => 'never']);
    $this->new->delete();
    $this->withSession([SessionAssurance::KEY => [$this->link->id => Verification::of($this->link, authenticatedAt: Verification::UNKNOWN)->toArray()]]);

    $this->deleteJson(route('keyring.sessions.destroy-others'))->assertOk();

    $this->postJson(route('keyring.authenticators.store', 'totp'))
        ->assertForbidden()
        ->assertExactJson(['status' => 'cannot-confirm', 'message' => 'We can\'t confirm that it\'s you with the sign-in methods on your account.']);
});

it('keeps a page of the app\'s own behind keyring.owner to what the account counts on', function () {
    Route::middleware(['web', 'auth', 'keyring.owner:15m'])->get('/danger', fn () => 'done');

    provedOnly($this->new);
    $this->getJson('/danger')->assertStatus(423);

    provedOnly($this->link);
    $this->getJson('/danger')->assertOk();

    $this->travel(16)->minutes();
    $this->getJson('/danger')->assertStatus(423);
});

it('doesn\'t take something new for laravel\'s own password.confirm', function () {
    Route::middleware(['web', 'auth', 'keyring:aal2'])->get('/aal2', fn () => 'reached');
    Keyring::fake()->pass('passkey');
    $this->verifiedWith($this->link)->freshAt(now()->subHours(2));

    // Raising the level takes any of the account's methods.
    $this->getJson('/aal2')->assertStatus(423);
    $this->postJson(route('keyring.confirm.verify', 'passkey'))->assertOk();
    $this->getJson('/aal2')->assertOk();

    expect(session('auth.password_confirmed_at'))->toBeNull();
});

it('doesn\'t take one of a new set of recovery codes for it either', function (string $age, bool $takes) {
    Route::middleware(['web', 'auth', 'keyring:aal2'])->get('/aal2', fn () => 'reached');
    $this->user->forceFill(['password' => 'password'])->saveQuietly();
    Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();
    $factory = Authenticator::factory()->recoveryCodes();
    ($age === 'old' ? $factory->established() : $factory)->for($this->user, 'authenticatable')->create();
    $this->actingAs($this->user->fresh())->withAssurance(Assurance::AAL1)->freshAt(now()->subHours(2));

    $this->getJson('/aal2')->assertStatus(423);
    $this->postJson(route('keyring.confirm.verify', 'recovery'), ['code' => 'aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aa'])->assertOk();

    expect(session('auth.password_confirmed_at') !== null)->toBe($takes);
})->with(['new' => ['new', false], 'old' => ['old', true]]);

it('doesn\'t let a younger account lose what it began with, or anybody take it for new', function () {
    $this->link->forceFill(['created_at' => now()->subDays(2)])->save();
    provedOnly($this->link, $this->new);

    $this->deleteJson(route('keyring.authenticators.destroy', $this->link->id))
        ->assertUnprocessable()
        ->assertJsonPath('frozen.reason', 'new-authenticator');
});

it('doesn\'t take what was new for what the account began with once support takes the rest off', function () {
    $this->travel(1)->minute();
    app(AuthenticatorChanges::class)->forceRemove($this->user, $this->link->id);

    provedOnly($this->new);
    $this->deleteJson(route('keyring.sessions.destroy-others'))->assertForbidden()->assertJsonPath('status', 'cannot-confirm');
    $this->postJson(route('keyring.authenticators.store', 'totp'))->assertForbidden()->assertJsonPath('status', 'cannot-confirm');

    // Something added after that is what it begins with again.
    $this->travel(1)->minute();
    $later = Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create();
    provedOnly($later);
    $this->deleteJson(route('keyring.authenticators.destroy', $this->new->id))->assertOk();
});

it('refuses a signed change that leaves the account on something new, and offers no proof for it', function () {
    $old = Authenticator::factory()->passkey()->established()->for($this->user, 'authenticatable')->create();
    $this->link->delete();
    provedOnly($old);

    $this->deleteJson(route('keyring.authenticators.destroy', $old->id))
        ->assertUnprocessable()
        ->assertJsonPath('frozen.reason', 'new-authenticator')
        ->assertJsonPath('frozen.skip', []);

    expect(fn () => app(AuthenticatorChanges::class)->remove($this->user, $old->id, proved: true))->toThrow(SignInChangesFrozen::class)
        // The app's own code still may.
        ->and(app(AuthenticatorChanges::class)->remove($this->user, $old->id, ignoreFreeze: true)->id)->toBe($old->id);
});

it('counts what support gives in the second that it takes the rest off', function () {
    app(AuthenticatorChanges::class)->forceRemoveAll($this->user);
    supportSetsPassword($this->user);
    $this->flushSession();
    $this->actingAs($this->user->fresh())->withAssurance(Assurance::AAL1);

    setPassword('the owner\'s own passphrase', 'support chose this one')->assertOk();
    $this->postJson(route('keyring.authenticators.store', 'totp'))->assertOk();
});

it('gives the routes that only end something keyring.owner, for as long as changes_middleware says', function (mixed $configured, array $toTakeAway) {
    $this->app['router']->middlewareGroup('sensitive', ['app.audit', 'keyring.fresh:5m']);
    config(['keyring.changes_middleware' => $configured]);

    expect(ChangesMiddleware::toTakeAway())->toBe($toTakeAway);
})->with([
    'the default' => [['keyring.fresh:15m'], [RequireOwner::class.':15m']],
    'another window, beside one of the app\'s own' => [['keyring.fresh:5m', 'app.audit'], [RequireOwner::class.':5m', 'app.audit']],
    'a group of the app\'s with it' => ['sensitive', ['app.audit', RequireOwner::class.':5m']],
    'by class' => [[RequireFreshVerification::class.':5m'], [RequireOwner::class.':5m']],
    'one that only looks like it' => [['keyring.freshly'], ['keyring.freshly']],
    'one as a string' => ['keyring.fresh', [RequireOwner::class]],
    'none' => [[], []],
]);

it('takes something new off with changes_middleware of the app\'s own, as far as that lets the owner', function (mixed $middleware, int $status) {
    $this->app['router']->middlewareGroup('sensitive', ['keyring.fresh:15m']);
    $this->app['router']->middlewareGroup('outer', ['sensitive', 'keyring:aal1']);
    config(['keyring.changes_middleware' => $middleware]);
    reloadRoutes();
    provedOnly($this->link);

    $this->deleteJson(route('keyring.authenticators.destroy', $this->new->id))->assertStatus($status);
    $this->deleteJson(route('keyring.sessions.destroy-others'))->assertStatus($status);
})->with([
    'the default' => [['keyring.fresh:15m'], 200],
    'a group of the app\'s with keyring.fresh in it' => ['sensitive', 200],
    'that group in another' => ['outer', 200],
    // What the setting says: a level holds for ending something as well.
    'a level beside it' => [['keyring:aal2', 'keyring.fresh:15m'], 423],
]);

describe('a password that support set over one that counts', function () {
    beforeEach(function () {
        Notification::fake();
        $this->link->delete();
        $this->user->forceFill(['password' => 'password'])->saveQuietly();
        $this->new->withMeta(AuthenticatorChanges::ADDED_WITHOUT_PASSWORD, true)->forceFill(['created_at' => now()->subDay()])->save();
    });

    it('leaves what was new beside that one new', function () {
        expect($this->user->fresh()->keyring->counts($this->new))->toBeFalse();

        supportSetsPassword($this->user);

        expect($this->user->fresh()->keyring->counts($this->new))->toBeFalse()
            ->and($this->user->fresh()->keyring->takesCurrentPassword())->toBeTrue();

        $this->actingAs($this->user->fresh());
        provedNothingBut($this->new);
        $this->postJson(route('keyring.authenticators.store', 'passkey'))->assertStatus(423);
        $this->deleteJson(route('keyring.sessions.destroy-others'))->assertStatus(423);
    });

    it('takes that off for the owner', function () {
        supportSetsPassword($this->user);
        $this->actingAs($this->user->fresh())->withAssurance(Assurance::AAL1);

        $this->deleteJson(route('keyring.authenticators.destroy', $this->new->id), ['password' => 'support chose this one'])->assertOk();
    });

    it('confirms beside an old second factor', function () {
        $app = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();
        supportSetsPassword($this->user);

        $this->actingAs($this->user->fresh());
        provedNothingBut($this->new);
        $this->deleteJson(route('keyring.sessions.destroy-others'))->assertStatus(423);

        provedOnly($app);
        $this->deleteJson(route('keyring.sessions.destroy-others'))->assertOk();
    });

    it('leaves nothing new for an undo of another address to spare', function () {
        $change = new PendingChange(['attribute' => 'email', 'value' => 'new@example.com', 'previous_value' => 'taylor@example.com', 'confirm_token' => PendingChange::hashToken('confirm'), 'current_token' => PendingChange::hashToken('current'), 'revert_token' => PendingChange::hashToken('revert'), 'signed_in_at' => now(), 'expires_at' => now()->addHours(20)]);
        $change->authenticatable()->associate($this->user)->save();
        $this->travel(1)->minute();
        supportSetsPassword($this->user);

        expect(app(EmailChanges::class)->revert($change, 'revert'))->toBeTrue()
            ->and($this->new->fresh())->toBeNull();
    });

    it('gives way to a reset by mail, which leaves nothing of that week', function () {
        supportSetsPassword($this->user);
        auth()->logout();

        resetWithLink('a brand new passphrase')->assertOk();

        expect($this->new->fresh())->toBeNull()
            ->and($this->user->fresh()->keyring->takesCurrentPassword())->toBeTrue();
    });

    it('goes on counting when support takes the second factor off after it', function (int $seconds) {
        $phone = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();
        supportSetsPassword($this->user);
        $this->travel($seconds)->seconds();
        app(AuthenticatorChanges::class)->forceRemove($this->user, $phone->id);

        expect($this->user->fresh()->keyring->counts($this->new))->toBeFalse()
            ->and(app(AuthenticatorChanges::class)->frozen($this->user))->not->toBeNull();

        $this->actingAs($this->user->fresh())->withAssurance(Assurance::AAL1);
        $this->deleteJson(route('keyring.authenticators.destroy', $this->new->id), ['password' => 'support chose this one'])->assertOk();
        $this->deleteJson(route('keyring.sessions.destroy-others'))->assertOk();
    })->with(['in the same second' => 0, 'a second later, as in one request' => 1, 'when they call again the next day' => 86_400]);

    it('doesn\'t begin to count for that where it didn\'t', function () {
        $link = Authenticator::factory()->sso('fake')->established()->for($this->user, 'authenticatable')->create();
        $this->user->forceFill(['password' => null])->saveQuietly();
        supportSetsPassword($this->user);
        $this->travel(1)->minute();
        app(AuthenticatorChanges::class)->forceRemove($this->user, $link->id);

        expect($this->user->fresh()->keyring->takesCurrentPassword())->toBeFalse()
            ->and($this->user->fresh()->keyring->counts($this->new))->toBeFalse();
    });

    it('is no loss where there was none that counted', function () {
        $this->user->forceFill(['password' => null])->saveQuietly();

        supportSetsPassword($this->user);

        expect($this->user->fresh()->keyring->signInChange()?->changed_at)->toBeNull();
    });
});

describe('a provider that isn\'t quite there', function () {
    it('is still the owner\'s way in under another name', function () {
        config(['keyring.sso.providers' => ['renamed' => config('keyring.sso.providers.fake')]]);
        reloadRoutes();
        provedNothingBut($this->new);

        $this->deleteJson(route('keyring.sessions.destroy-others'))->assertStatus(423);
        $this->postJson(route('keyring.authenticators.store', 'passkey'))->assertStatus(423);
        $this->getJson(route('keyring.confirm.challenge'))->assertJsonPath('props.factor', 'sso')->assertJsonPath('props.challenge.provider', 'renamed');
    });

    it('is found by its issuer where its old name is another one\'s now', function () {
        config(['keyring.sso.providers' => [
            'fake' => [...config('keyring.sso.providers.fake'), 'issuer' => 'https://another.test'],
            'work' => config('keyring.sso.providers.fake'),
        ]]);
        provedNothingBut($this->new);

        $this->deleteJson(route('keyring.sessions.destroy-others'))->assertStatus(423);
        $this->getJson(route('keyring.confirm.challenge'))
            ->assertJsonPath('props.authenticator.id', $this->link->id)
            ->assertJsonPath('props.challenge.provider', 'work');

        // With only the other one there, it still counts, and there's
        // nowhere to send them.
        config(['keyring.sso.providers.work' => null]);
        $this->flushSession();
        $this->actingAs($this->user->fresh());
        provedNothingBut($this->new);
        $this->deleteJson(route('keyring.sessions.destroy-others'))->assertForbidden();
        expect($this->user->fresh()->keyring->counts($this->link))->toBeTrue();
    });

    it('is a loss like any other', function (bool $isBroken) {
        $this->new->withMeta(AuthenticatorChanges::ADDED_WITHOUT_PASSWORD, true)->forceFill(['created_at' => now()->subDay()])->save();
        provedNothingBut($this->link, $this->new);

        if ($isBroken) {
            config(['keyring.sso.providers.fake.client_id' => null]);
        }

        // Not while the account is frozen, also by whoever has its proof.
        $this->deleteJson(route('keyring.authenticators.destroy', $this->link->id))->assertUnprocessable()->assertJsonPath('frozen.reason', 'new-authenticator');

        app(AuthenticatorChanges::class)->forceRemove($this->user, $this->link->id);
        expect($this->user->fresh()->keyring->signInChange()?->changed_at)->not->toBeNull()
            ->and($this->user->fresh()->keyring->counts($this->new))->toBeFalse();
    })->with(['while it works' => false, 'while it can\'t be built' => true]);

    it('is no way in to fall back on where it only might be the one', function (string $tenant) {
        $this->link->delete();
        Authenticator::factory()->sso('contoso', issuer: 'https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0')->established()->for($this->user, 'authenticatable')->create();
        $this->new->forceFill(['created_at' => now()->subMonth()])->save();
        config(['keyring.sso.providers' => ['acme' => ['driver' => 'microsoft', 'tenant' => $tenant, 'client_id' => 'id', 'client_secret' => 'secret']]]);
        provedNothingBut($this->new);

        $this->deleteJson(route('keyring.authenticators.destroy', $this->new->id))->assertJsonValidationErrors(['authenticator' => __('keyring::keyring.last_factor')]);
    })->with(['another tenant' => '22222222-2222-2222-2222-222222222222', 'one named by its domain' => 'acme.example']);

    it('keeps what came after it new while it can\'t be built, and is no way to confirm', function () {
        config(['keyring.sso.providers.fake.client_id' => null]);
        provedNothingBut($this->new);

        $this->deleteJson(route('keyring.sessions.destroy-others'))->assertForbidden()->assertJsonPath('status', 'cannot-confirm');
        $this->postJson(route('keyring.authenticators.store', 'passkey'))->assertForbidden();

        // It's no way in to fall back on either.
        $keyring = $this->user->fresh()->keyring;
        expect($keyring->without($this->new)->canSignIn())->toBeFalse()
            ->and($keyring->counts($this->link))->toBeTrue();
    });
});

it('takes something new off with a short password, once support took the second factor it was short beside', function () {
    $this->link->delete();
    $this->user->forceFill(['password' => 'short 10!!'])->saveQuietly();
    $phone = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();
    $this->new->withMeta(AuthenticatorChanges::ADDED_WITHOUT_PASSWORD, true)->save();
    app(AuthenticatorChanges::class)->forceRemove($this->user, $phone->id);
    $this->actingAs($this->user->fresh())->withAssurance(Assurance::AAL1);

    // It's still typed, and has to be right.
    $this->deleteJson(route('keyring.authenticators.destroy', $this->new->id), ['password' => 'not that one'])->assertJsonValidationErrors('password');
    $this->deleteJson(route('keyring.authenticators.destroy', $this->new->id), ['password' => 'short 10!!'])->assertOk();

    // One that counts is why it may be short.
    $vouched = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    provedOnly($vouched);
    $this->deleteJson(route('keyring.authenticators.destroy', $vouched->id), ['password' => 'short 10!!'])
        ->assertJsonValidationErrors(['password' => __('keyring::keyring.password_too_short_alone', ['min' => 15])]);
});

it('takes a longer password beside a second factor that doesn\'t count', function (bool $counts) {
    $this->link->delete();
    $this->user->forceFill(['password' => 'a much longer passphrase'])->saveQuietly();
    $this->new->withMeta(AuthenticatorChanges::ADDED_WITHOUT_PASSWORD, $counts ? null : true)->save();
    $this->actingAs($this->user->fresh());
    provedOnly($this->new);

    $answer = $this->putJson(route('user-password.update'), ['current_password' => 'a much longer passphrase', 'password' => 'short 10!!', 'password_confirmation' => 'short 10!!']);

    $counts ? $answer->assertOk() : $answer->assertJsonValidationErrors('password');
})->with(['added with the password typed' => true, 'added without' => false]);

describe('a factor the app dropped', function () {
    beforeEach(function () {
        Notification::fake();
        $this->user->forceFill(['password' => 'password'])->saveQuietly();
        $this->link->delete();
        $this->new->forceFill(['factor' => 'dropped'])->save();
        $this->actingAs($this->user->fresh());
    });

    it('keeps nobody from ending other sessions, and from changing anything', function () {
        $this->withAssurance(Assurance::AAL1);

        $this->deleteJson(route('keyring.sessions.destroy-others'))->assertOk();
        $this->postJson(route('keyring.authenticators.store', 'totp'))->assertStatus(423);
    });

    it('is no reason to refuse the confirm for that', function () {
        $this->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());

        $this->deleteJson(route('keyring.sessions.destroy-others'))->assertStatus(423);
        $this->postJson(route('keyring.confirm.verify', 'password'), ['password' => 'password'])->assertOk();
        $this->deleteJson(route('keyring.sessions.destroy-others'))->assertOk();

        // It's no answer to Laravel's own password.confirm, and one for a
        // change is still refused.
        expect(session('auth.password_confirmed_at'))->toBeNull();
        $this->postJson(route('keyring.authenticators.store', 'totp'))->assertStatus(423);
        $this->postJson(route('keyring.confirm.verify', 'password'), ['password' => 'password'])->assertUnprocessable();
    });

    it('goes with a reset when it\'s new, so they can sign in', function () {
        auth()->logout();
        $this->flushSession();

        resetWithLink('a brand new passphrase')->assertOk();

        $this->postJson(route('login.store'), ['email' => 'taylor@example.com', 'password' => 'a brand new passphrase'])->assertOk();
    });
});

describe('a lost phone, after new recovery codes', function () {
    beforeEach(function () {
        Keyring::factors([WebAuthn::passkeys(), Totp::class, RecoveryCodes::class, EmailCode::asSignIn()]);
        $this->link->delete();
        $this->new->delete();
        $this->phone = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();
        $this->codes = Authenticator::factory()->recoveryCodes()->established()->for($this->user, 'authenticatable')->create();
        $this->actingAs($this->user->fresh());
        provedNothingBut($this->codes, with: 'email-code');
    });

    function makeNewCodes(): void
    {
        test()->postJson(route('keyring.authenticators.store', 'recovery'))->assertOk();
        test()->postJson(route('keyring.authenticators.confirm', 'recovery'))->assertOk();
    }

    it('comes off with the code that was used, for as long as that would have counted', function (int $minutes, int $times, int $status) {
        for ($i = 0; $i < $times; $i++) {
            makeNewCodes();
        }

        $this->travel($minutes)->minutes();

        $this->deleteJson(route('keyring.authenticators.destroy', $this->phone->id))->assertStatus($status);
    })->with([
        'before making any' => [0, 0, 200],
        'at once' => [0, 1, 200],
        'after other ones again' => [1, 2, 200],
        'at fifteen minutes' => [15, 1, 200],
        'after that' => [16, 1, 423],
    ]);

    it('never counts for longer, whatever window a page of the app\'s own takes', function () {
        Route::middleware(['web', 'auth', 'keyring.owner:1h'])->get('/end-it', fn () => 'ended');
        makeNewCodes();
        $this->travel(16)->minutes();

        $this->getJson('/end-it')->assertStatus(423);
        expect(app(SessionAssurance::class)->all())->toHaveCount(1);
    });

    it('doesn\'t come off with a code of the new set alone', function () {
        $this->codes->forceFill(['created_at' => now()->subMinute()])->save();

        $this->deleteJson(route('keyring.authenticators.destroy', $this->phone->id))->assertStatus(423);
    });

    it('doesn\'t come off with a code of a set that somebody else replaced', function () {
        $this->codes->delete();
        Authenticator::factory()->recoveryCodes()->for($this->user, 'authenticatable')->create();

        $this->deleteJson(route('keyring.authenticators.destroy', $this->phone->id))->assertStatus(423);

        // Nor once this session had made others itself.
        $this->user->authenticators()->where('factor', 'recovery')->delete();
        Authenticator::factory()->recoveryCodes()->established()->for($this->user, 'authenticatable')->create();
        $this->deleteJson(route('keyring.authenticators.destroy', $this->phone->id))->assertStatus(423);
    });

    it('takes what was used with it along', function () {
        makeNewCodes();
        $this->deleteJson(route('keyring.authenticators.destroy', $this->phone->id))->assertOk();

        expect($this->user->authenticators()->count())->toBe(0)
            ->and(app(SessionAssurance::class)->all())->toHaveCount(1);
    });
});

it('counts at exactly a week, and is frozen until then', function (int $seconds, bool $counts) {
    $this->new->forceFill(['created_at' => now()->subDays(7)->addSeconds($seconds)])->save();

    expect($this->user->fresh()->keyring->counts($this->new->fresh()))->toBe($counts)
        ->and(app(AuthenticatorChanges::class)->frozen($this->user) === null)->toBe($counts);
})->with(['a second short' => [1, false], 'exactly' => [0, true], 'a second over' => [-1, true]]);

it('takes a sign-in method without a date for an old one', function () {
    $this->new->timestamps = false;
    $this->new->forceFill(['created_at' => null])->save();

    expect($this->user->fresh()->keyring->counts($this->new->fresh()))->toBeTrue()
        ->and($this->user->fresh()->keyring->goesWithReset(3600))->toBeEmpty();
});

it('answers for an unfinished enrollment only after the full check, and never counts it', function () {
    $unfinished = Authenticator::factory()->totp()->unconfirmed()->for($this->user, 'authenticatable')->create();
    provedOnly($this->link);

    $this->deleteJson(route('keyring.authenticators.destroy', $unfinished->id))->assertStatus(423);
    expect($this->user->fresh()->keyring->counted()->all()->contains('id', $unfinished->id))->toBeFalse();
});

it('forgets what support took off in every session that proved it', function () {
    $app = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();
    provedNothingBut($this->link, $app);
    app(AuthenticatorChanges::class)->forceRemove($this->user, $app->id);

    expect(app(SessionAssurance::class)->all())->toHaveCount(1);
});

it('doesn\'t take a confirm for ending something for one for a change', function () {
    Notification::fake();
    provedOnly($this->link);

    $this->deleteJson(route('keyring.sessions.destroy-others'))->assertOk();
    $this->postJson(route('keyring.authenticators.store', 'passkey'))->assertStatus(423);
    $this->putJson(route('user-password.update'), ['password' => 'a much longer passphrase', 'password_confirmation' => 'a much longer passphrase'])->assertStatus(423);
    $this->postJson(route('keyring.email.store'), ['email' => 'new@example.com'])->assertStatus(423);
    $this->patchJson(route('keyring.authenticators.update', $this->new->id), ['name' => 'Mine'])->assertStatus(423);
});

it('asks for a fresh verification before saying an authenticator isn\'t theirs', function () {
    $this->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());

    $this->deleteJson(route('keyring.authenticators.destroy', '01jexample0000000000000000'))->assertStatus(423);
});

describe('a password that was set from a session', function () {
    beforeEach(function () {
        Notification::fake();
        $this->new->delete();
        $this->actingAs($this->user)->verifiedWith($this->link);
        setPassword('set from a session')->assertOk();
    });

    it('is the owner\'s to replace without knowing it, with a week of its own for the next', function () {
        $this->travel(6)->days();
        $this->flushSession();
        $this->actingAs($this->user->fresh())->verifiedWith($this->link)->freshAt(now());

        setPassword('the owner\'s own passphrase')->assertOk();

        expect(Hash::check('the owner\'s own passphrase', $this->user->fresh()->password))->toBeTrue()
            ->and(passwordOf($this->user)->created_at->timestamp)->toBe(now()->timestamp)
            ->and($this->user->fresh()->keyring->takesCurrentPassword())->toBeFalse();
    });

    it('is typed for the next once it has been there a while, which then counts at once', function () {
        $this->travel(8)->days();
        $this->flushSession();
        $this->actingAs($this->user->fresh())->verifiedWith($this->link)->freshAt(now());

        setPassword('the owner\'s own passphrase')->assertJsonValidationErrors('current_password');
        setPassword('the owner\'s own passphrase', 'set from a session')->assertOk();

        expect($this->user->fresh()->keyring->takesCurrentPassword())->toBeTrue();
    });

    it('is no loss when another takes its place', function () {
        setPassword('the next from that session')->assertOk();

        expect($this->user->fresh()->keyring->signInChange()?->changed_at)->toBeNull()
            ->and($this->user->fresh()->keyring->counts($this->link))->toBeTrue();
    });

    it('can\'t be chosen again to look like another', function () {
        setPassword('set from a session')->assertJsonValidationErrors(['password' => __('keyring::keyring.password_unchanged')]);
    });

    it('is asked for, however new, where it\'s all there is', function () {
        config(['keyring.sso.providers' => []]);
        $this->withAssurance(Assurance::AAL1);

        setPassword('the owner\'s own passphrase')->assertJsonValidationErrors('current_password');
        setPassword('the owner\'s own passphrase', 'set from a session')->assertOk();
    });

    it('goes by whether the old one was typed, also when its week ends while the next is saved', function () {
        $this->travelTo($this->user->fresh()->keyring->signInChange()->password_set_at->addDays(7)->subSecond());
        $user = $this->user->fresh();

        app(PasswordChanges::class)->change($user, function () use ($user) {
            $this->travel(5)->seconds();
            $user->forceFill(['password' => 'the owner\'s own passphrase'])->save();
        }, null);

        expect(passwordOf($user)->created_at->timestamp)->toBe(now()->timestamp);
    });

    it('is taken off without knowing it', function () {
        $this->deleteJson(route('user-password.destroy'))->assertOk()->assertJsonPath('status', 'password-removed');

        expect($this->user->fresh()->password)->toBeNull()
            ->and(app(AuthenticatorChanges::class)->frozen($this->user))->toBeNull();
    });

    it('isn\'t asked for to take the last second factor off', function () {
        $app = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create(['meta' => [AuthenticatorChanges::ADDED_WITHOUT_PASSWORD => true]]);

        $this->deleteJson(route('keyring.authenticators.destroy', $app->id))->assertOk();
    });
});

describe('a password reset', function () {
    beforeEach(function () {
        Notification::fake();
        $this->user->forceFill(['password' => 'password'])->saveQuietly();
        auth()->logout();
        $this->flushSession();
    });

    it('takes off the second factors of the last week, with their codes, and tells the user', function () {
        Authenticator::factory()->recoveryCodes()->for($this->user, 'authenticatable')->create();
        Event::fake([AuthenticatorRemoved::class]);

        resetWithLink('a brand new passphrase')->assertOk();

        expect($this->user->authenticators()->count())->toBe(0);
        Event::assertDispatchedTimes(AuthenticatorRemoved::class, 3);
    });

    it('takes none off beside an older one, or for longer than a link works', function (int $days, int $minutes, bool $stays) {
        $this->new->forceFill(['created_at' => now()->subDays($days)->subMinutes($minutes)])->save();

        resetWithLink('a brand new passphrase')->assertOk();

        expect($this->new->fresh() !== null)->toBe($stays);
    })->with([
        'a week and a minute, as the link may be from before that' => [7, 1, false],
        'a week and a link\'s hour' => [7, 61, true],
    ]);

    it('keeps new ones beside an older one, but for what signs in by itself', function () {
        Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();
        $app = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();

        resetWithLink('a brand new passphrase')->assertOk();

        expect($app->fresh())->not->toBeNull()->and($this->new->fresh())->toBeNull();
    });

    it('takes a short password beside a second factor that stays', function () {
        Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();

        resetWithLink('tenchars12')->assertOk();

        expect($this->new->fresh())->toBeNull();
    });

    it('takes nothing off for being new where established_after is 0', function () {
        config(['keyring.authenticator_changes.established_after' => 0]);

        resetWithLink('tenchars12')->assertOk();

        expect($this->new->fresh())->not->toBeNull()->and($this->link->fresh())->toBeNull();
    });

    it('takes a password that\'s long enough alone where the second factor goes', function () {
        resetWithLink('tenchars12')->assertJsonValidationErrors('password');

        expect(Hash::check('password', $this->user->fresh()->password))->toBeTrue()
            ->and($this->new->fresh())->not->toBeNull();
    });
});

it('lets an old passkey sign for removing a password that counts, and nothing new', function () {
    Notification::fake();
    $key = new VirtualAuthenticator;
    $this->user->forceFill(['password' => 'password'])->saveQuietly();
    $old = keyFor($this->user, $key);
    $old->forceFill(['created_at' => now()->subMonth()])->save();
    $this->actingAs($this->user->fresh())->verifiedWith($old);
    $this->getJson(route('keyring.sessions.index'))->assertOk();

    $this->deleteJson(route('user-password.destroy'), ['current_password' => 'password'])
        ->assertJsonPath('frozen.reason', 'new-authenticator')
        ->assertJsonPath('frozen.skip', ['passkey']);

    $options = $this->postJson(route('keyring.authenticators.proof-options', 'passkey'), ['action' => 'remove', 'target' => 'password'])->assertOk()->json('options');
    $this->deleteJson(route('user-password.destroy'), ['current_password' => 'password', 'proof' => ['factor' => 'passkey', 'credential' => $key->assert($options)]])->assertOk();

    expect($this->user->fresh()->password)->toBeNull();
});

/**
 * Support sets one with a tool of the app's, without the one there was.
 */
function supportSetsPassword(User $user): void
{
    $user = $user->fresh();

    app(PasswordChanges::class)->change($user, fn () => $user->forceFill(['password' => 'support chose this one'])->save(), null);
}

/**
 * The session proved exactly these, just now, and no password.
 */
function provedNothingBut(Authenticator|string ...$proved): void
{
    $proofs = collect($proved)->map(fn (Authenticator|string $one) => Verification::of(is_string($one) ? Authenticator::virtual(Keyring::factor($one), test()->user, $one) : $one));

    test()->withSession([SessionAssurance::KEY => $proofs->mapWithKeys(fn (Verification $one) => [$one->authenticator ?? $one->factor => $one->toArray()])->all()]);
}

function setPassword(string $new, ?string $current = null): TestResponse
{
    return test()->putJson(route('user-password.update'), array_filter(['current_password' => $current, 'password' => $new, 'password_confirmation' => $new]));
}

function resetWithLink(string $new): TestResponse
{
    return test()->postJson(route('password.update'), [
        'token' => PasswordBroker::broker()->createToken(test()->user->fresh()),
        'email' => 'taylor@example.com',
        'password' => $new,
        'password_confirmation' => $new,
    ]);
}

function passwordOf(User $user): Authenticator
{
    return $user->fresh()->keyring->of(Password::KEY)->sole();
}

describe('another address', function () {
    beforeEach(function () {
        Notification::fake();
        $this->new->delete();
        $this->key = new VirtualAuthenticator;
        $this->old = keyFor($this->user, $this->key);
        $this->old->forceFill(['created_at' => now()->subMonth()])->save();
        $this->actingAs($this->user)->verifiedWith($this->link, $this->old);
        $this->getJson(route('keyring.sessions.index'))->assertOk();
    });

    it('is called off by what the account counts on, and nothing less', function () {
        askForAddress('new@example.com')->assertOk();
        provedNothingBut($this->new);
        $this->deleteJson(route('keyring.email.destroy'))->assertStatus(423);
        expect(PendingChange::sole()->isPending())->toBeTrue();

        provedNothingBut($this->link, $this->old);
        $this->deleteJson(route('keyring.email.destroy'))->assertOk();
        expect(PendingChange::sole()->isPending())->toBeFalse();
    });

    it('is called off by whoever has only what a younger account began with, or a provider that never says when', function (string $freshness, int $daysAgo) {
        config(['keyring.sso.providers.fake.freshness' => $freshness]);
        $this->new->delete();
        $this->user->authenticators()->whereKeyNot($this->link->id)->delete();
        $this->link->forceFill(['created_at' => now()->subDays($daysAgo)])->save();
        $this->withSession([SessionAssurance::KEY => [$this->link->id => Verification::of($this->link, authenticatedAt: $freshness === 'never' ? Verification::UNKNOWN : null)->toArray()]]);

        $this->deleteJson(route('keyring.email.destroy'))->assertOk();
    })->with(['young' => ['reauthenticate', 1], 'never says when' => ['never', 30], 'both' => ['never', 1]]);

    it('takes a signature of an old passkey in the current one\'s place, for the address it names', function () {
        askForAddress('New@example.com', ['factor' => 'passkey', 'credential' => signFor('new@example.com', $this->key)])->assertOk();

        $this->getJson(route('keyring.email.show'))->assertJsonPath('pending.email', 'new@example.com')->assertJsonPath('pending.needsCurrentConfirmation', false);
    });

    it('refuses a signature for another address, or another change', function (string $action, string $target) {
        $options = $this->postJson(route('keyring.authenticators.proof-options', 'passkey'), ['action' => $action, 'target' => $target])->assertOk()->json('options');

        askForAddress('new@example.com', ['factor' => 'passkey', 'credential' => $this->key->assert($options)])->assertJsonValidationErrors('proof');

        expect(PendingChange::query()->count())->toBe(0);
    })->with([
        'another address' => ['email', 'other@example.com'],
        'another change' => ['remove', 'new@example.com'],
    ]);

    it('takes no signature of a passkey that\'s new', function () {
        $this->old->forceFill(['created_at' => now()->subDays(6)])->save();

        $this->postJson(route('keyring.authenticators.proof-options', 'passkey'), ['action' => 'email', 'target' => 'new@example.com'])
            ->assertJsonValidationErrors('proof');
    });

    it('takes no code from an authenticator app, also where one may sign for other changes', function () {
        config(['keyring.authenticator_changes.skip_with_totp' => true]);
        $app = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();

        askForAddress('new@example.com', ['factor' => 'totp', 'code' => totpCode($app->secret)])->assertJsonValidationErrors('proof');

        expect(PendingChange::query()->count())->toBe(0);
    });

    it('takes a signature for an account that has no address, and nothing less', function () {
        // Otherwise an account has to verify one before it's signed in.
        config(['keyring.registration.reveal_taken' => true]);
        Schema::table('users', fn (Blueprint $table) => $table->string('email')->nullable()->change());
        Keyring::withoutProtection(fn () => $this->user->forceFill(['email' => null, 'email_verified_at' => null])->save());

        askForAddress('new@example.com')->assertJsonValidationErrors('proof');
        askForAddress('new@example.com', ['factor' => 'passkey', 'credential' => signFor('new@example.com', $this->key)])->assertOk();

        Notification::assertSentOnDemandTimes(EmailChangeNotice::class, 0);
        $url = null;
        Notification::assertSentOnDemand(ConfirmEmailChange::class, function (ConfirmEmailChange $mail) use (&$url) {
            return (bool) $url = $mail->url;
        });
        expect(app(EmailChanges::class)->confirm(PendingChange::sole(), Str::afterLast($url, '/')))->toBe(EmailConfirmation::Applied)
            ->and($this->user->fresh()->email)->toBe('new@example.com');
    });

    it('is refused for an address nobody verified, signed or not', function () {
        config(['keyring.registration.reveal_taken' => true]);
        $this->user->forceFill(['email_verified_at' => null])->saveQuietly();

        askForAddress('new@example.com', ['factor' => 'passkey', 'credential' => signFor('new@example.com', $this->key)])
            ->assertJsonValidationErrors(['email' => __('keyring::keyring.verify_email_to_change')]);
    });
});

describe('undoing another address', function () {
    beforeEach(function () {
        Notification::fake();
        $this->new->delete();
        $this->link->forceFill(['created_at' => now()->subHours(2)])->save();
        $this->actingAs($this->user)->verifiedWith($this->link);
    });

    it('leaves what a younger account began with, and takes off the rest', function () {
        $before = Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create(['created_at' => now()->subHour()]);
        $revert = askAndGetUndo();
        $after = Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create(['created_at' => now()->addMinute()]);

        expect(app(EmailChanges::class)->revert(PendingChange::sole(), $revert))->toBeTrue()
            ->and($this->link->fresh())->not->toBeNull()
            ->and($before->fresh())->toBeNull()
            ->and($after->fresh())->toBeNull();
    });

    it('leaves nothing new once something the account counted on has gone since', function () {
        $revert = askAndGetUndo();
        $this->travel(1)->minute();
        SignInChange::query()->create(['authenticatable_type' => $this->user->getMorphClass(), 'authenticatable_id' => $this->user->getKey(), 'changed_at' => now()]);

        expect(app(EmailChanges::class)->revert(PendingChange::sole(), $revert))->toBeTrue()
            ->and($this->link->fresh())->toBeNull();
    });

    it('goes back as far as the longer of the two settings', function (string $deprecated, bool $stays) {
        config(['keyring.email_changes.established_after' => $deprecated]);
        $this->link->forceFill(['created_at' => now()->subMonth()])->save();
        $added = Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create(['created_at' => now()->subDays(10)]);
        $recent = Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create(['created_at' => now()->subDays(6)]);
        $revert = askAndGetUndo();

        app(EmailChanges::class)->revert(PendingChange::sole(), $revert);

        expect($added->fresh() !== null)->toBe($stays)->and($recent->fresh())->toBeNull();
    })->with([
        'a longer one' => ['14d', false],
        'a shorter one, which doesn\'t count' => ['1d', true],
    ]);
});

/**
 * A passkey of the user's that this key answers for.
 */
function keyFor(User $user, VirtualAuthenticator $key): Authenticator
{
    ['credential_id' => $id, 'credential' => $record] = passkeyRow($user, $key);

    return Authenticator::factory()->passkey()->for($user, 'authenticatable')->create(['credential_id' => $id, 'public_key' => $record]);
}

/**
 * @return array<string, mixed>
 */
function signFor(string $email, VirtualAuthenticator $key): array
{
    return $key->assert(test()->postJson(route('keyring.authenticators.proof-options', 'passkey'), ['action' => 'email', 'target' => $email])->assertOk()->json('options'));
}

/**
 * @param  array<string, mixed>|null  $proof
 */
function askForAddress(string $email, ?array $proof = null): TestResponse
{
    return test()->postJson(route('keyring.email.store'), ['email' => $email, ...$proof === null ? [] : ['proof' => $proof]]);
}

/**
 * Ask for another address, and read the link that undoes it from the mail.
 */
function askAndGetUndo(): string
{
    test()->verifiedWith(...test()->user->authenticators()->get());
    askForAddress('new@example.com')->assertOk();
    $url = '';
    Notification::assertSentOnDemand(EmailChangeNotice::class, function (EmailChangeNotice $notice) use (&$url) {
        return (bool) $url = $notice->revertUrl;
    });

    return Str::afterLast($url, '/');
}
