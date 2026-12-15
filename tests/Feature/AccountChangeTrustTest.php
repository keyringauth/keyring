<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Keyring\Changes\AuthenticatorChanges;
use Keyring\Enums\Assurance;
use Keyring\Exceptions\SignInChangesFrozen;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\SingleSignOn;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Http\Middleware\RequireFreshVerification;
use Keyring\Http\Middleware\RequireOwner;
use Keyring\Login\Verification;
use Keyring\Models\Authenticator;
use Keyring\Sessions\SessionAssurance;
use Keyring\Support\ChangesMiddleware;
use Keyring\Testing\FakeIdentityProvider;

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

it('doesn\'t let a younger account lose what it began with, or anybody take it for new', function () {
    $this->link->forceFill(['created_at' => now()->subDays(2)])->save();
    provedOnly($this->link, $this->new);

    $this->deleteJson(route('keyring.authenticators.destroy', $this->link->id))
        ->assertUnprocessable()
        ->assertJsonPath('frozen.reason', 'new-authenticator');
});

it('doesn\'t take what was new for what the account began with once support takes the rest off', function () {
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

it('gives the routes that only end something keyring.owner, for as long as changes_middleware says', function (mixed $configured, array $toTakeAway) {
    config(['keyring.changes_middleware' => $configured]);

    expect(ChangesMiddleware::toTakeAway())->toBe($toTakeAway);
})->with([
    'the default' => [['keyring.fresh:15m'], ['keyring.owner:15m']],
    'another window, beside one of the app\'s own' => [['keyring.fresh:5m', 'app.audit'], ['keyring.owner:5m', 'app.audit']],
    'by class' => [[RequireFreshVerification::class.':5m'], [RequireOwner::class.':5m']],
    'one that only looks like it' => [['keyring.freshly'], ['keyring.freshly']],
    'one as a string' => ['keyring.fresh', ['keyring.owner']],
    'none' => [[], []],
]);

it('asks for a fresh verification before saying an authenticator isn\'t theirs', function () {
    $this->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());

    $this->deleteJson(route('keyring.authenticators.destroy', '01jexample0000000000000000'))->assertStatus(423);
});
