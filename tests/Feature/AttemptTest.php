<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Validation\ValidationException;
use Keyring\Changes\AuthenticatorChanges;
use Keyring\Enums\Assurance;
use Keyring\Enums\Category;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\Totp;
use Keyring\Login\Requirement;
use Keyring\Models\Authenticator;
use Keyring\Notifications\SecondFactorFailed;
use Keyring\Tests\Fixtures\SingleSignOn;

// Starting a sign in from an app's own route, as a social login's callback does.
beforeEach(function () {
    Keyring::factors([Password::class, Totp::class, SingleSignOn::class]);

    Route::middleware('web')->get('/sso/callback', function (Request $request) {
        try {
            return Keyring::attempt($request, 'sso');
        } catch (ValidationException $e) {
            return to_route('login')->withErrors($e->errors());
        }
    });

    $this->user = taylor();
    SingleSignOn::$vouchedFor = 'taylor@example.com';
});

it('signs in the user the provider vouched for', function () {
    $this->get('/sso/callback')->assertRedirect('/dashboard');

    $this->assertAuthenticatedAs($this->user);
});

it('still asks for a second factor the user has', function () {
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();

    $this->get('/sso/callback')->assertRedirect(route('keyring.login.challenge'));
    $this->assertGuest();

    $this->post(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertRedirect('/dashboard');
    $this->assertAuthenticatedAs($this->user);
});

it('asks for the second factor on a page that needs AAL2 after a sign in the policy let through alone', function () {
    Keyring::require(Requirement::aal1());
    Route::middleware(['web', 'auth', 'keyring:aal2'])->get('/billing', fn () => 'billing');
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();

    $this->get('/sso/callback')->assertRedirect('/dashboard');

    $this->get('/billing')->assertRedirect(route('keyring.confirm.challenge'));
    $this->getJson(route('keyring.confirm.challenge'))->assertOk()->assertJsonPath('props.factor', 'totp')->assertJsonPath('props.alternatives', []);
    $this->post(route('keyring.confirm.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertRedirect('http://localhost/billing');
    $this->get('/billing')->assertOk();
});

it('names the sign-in method that vouched for the user when their second factor fails', function () {
    Notification::fake();
    Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();

    $this->get('/sso/callback')->assertRedirect(route('keyring.login.challenge'));
    $this->post(route('keyring.login.verify', 'totp'), ['code' => '000000'])->assertSessionHasErrors();

    // It keeps no authenticators, so it's the name it gives the user's.
    Notification::assertSentTo($this->user, SecondFactorFailed::class, fn (SecondFactorFailed $notice) => $notice->name === 'Single sign-on');
});

it('fails like a wrong password when the provider vouched for no one here', function () {
    SingleSignOn::$vouchedFor = 'stranger@example.com';

    $this->get('/sso/callback')->assertRedirect('/login')->assertSessionHasErrors(['email' => __('auth.failed')]);
    $this->assertGuest();
});

it('counts those failures against the address like any other sign in', function () {
    config(['keyring.limits.per_ip' => 2]);
    SingleSignOn::$vouchedFor = null;

    $this->get('/sso/callback');
    $this->get('/sso/callback');
    $this->get('/sso/callback')->assertSessionHasErrors('email');

    expect(session('errors')->first('email'))->toContain('Too many');
});

it('only starts a sign in with a factor that can', function () {
    Route::middleware('web')->get('/totp/callback', fn (Request $request) => Keyring::attempt($request, 'totp'));

    $this->get('/totp/callback')->assertNotFound();
});

it('drops a half-finished sign in when a new one starts', function () {
    Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    $other = taylor(['email' => 'abigail@example.com']);

    $this->get('/sso/callback')->assertRedirect(route('keyring.login.challenge'));

    SingleSignOn::$vouchedFor = 'abigail@example.com';
    $this->get('/sso/callback')->assertRedirect('/dashboard');

    $this->assertAuthenticatedAs($other);
});

// The provider's answer only arrives with the request that starts a sign in,
// so a challenge or a step-up has nothing of its own to check.
it('does not offer a factor that can only start a sign in as a way to confirm', function () {
    Route::middleware(['web', 'auth', 'keyring.fresh:15m'])->get('/account', fn () => 'danger zone');

    $this->get('/sso/callback')->assertRedirect('/dashboard');
    $this->travel(16)->minutes();

    $this->get('/account')->assertRedirect(route('keyring.confirm.challenge'));

    $this->inertia()->get(route('keyring.confirm.challenge'))
        ->assertJsonPath('props.factor', 'password')
        ->assertJsonPath('props.alternatives', []);
});

it('refuses to confirm with a factor that can only start a sign in', function () {
    Route::middleware(['web', 'auth', 'keyring.fresh:15m'])->get('/account', fn () => 'danger zone');

    $this->get('/sso/callback')->assertRedirect('/dashboard');
    $this->travel(16)->minutes();
    $this->get('/account')->assertRedirect(route('keyring.confirm.challenge'));

    $this->post(route('keyring.confirm.verify', 'sso'))->assertSessionHasErrors();

    $this->get('/account')->assertRedirect(route('keyring.confirm.challenge'));
});

// Nothing changes for such a factor on a fresh verification: it still
// counts toward what's asked, as it did before identity providers came
// along. A user who can't give the rest on the confirm page hears that
// before being asked for anything, rather than after proving what they
// could.
it('tells a user with nothing else the confirm page can ask for before they prove anything', function () {
    Route::middleware(['web', 'auth', 'keyring.fresh:15m'])->get('/account', fn () => 'danger zone');
    $this->user->forceFill(['password' => null])->saveQuietly();
    $totp = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();

    $this->get('/sso/callback')->assertRedirect(route('keyring.login.challenge'));
    $this->post(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertRedirect('/dashboard');
    $this->travel(16)->minutes();

    $this->getJson('/account')->assertForbidden()->assertJsonPath('status', 'cannot-confirm');
});

it('starts a confirm again once what it still waited for is off the account', function () {
    $user = $this->user;
    $new = Authenticator::factory()->totp()->for($user, 'authenticatable')->create(['meta' => [AuthenticatorChanges::ADDED_WITHOUT_PASSWORD => true]]);
    $this->actingAs($user)->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());
    $this->postJson(route('keyring.authenticators.store', 'recovery'))->assertStatus(423);
    $this->postJson(route('keyring.confirm.verify', 'password'), ['password' => 'password'])->assertAccepted();
    $this->getJson(route('keyring.confirm.challenge'))->assertJsonPath('props.factor', 'totp');
    $new->delete();

    $this->getJson(route('keyring.confirm.challenge'))->assertOk()->assertJsonPath('props.factor', 'password');
    $this->postJson(route('keyring.confirm.verify', 'password'), ['password' => 'password'])->assertOk();
});

it('confirms beside a way in that shows the user has something, and that no page can ask for', function () {
    Keyring::factors([Password::class, Totp::class, new class extends SingleSignOn
    {
        public function key(): string
        {
            return 'badge';
        }

        public function categories(Authenticator $authenticator): array
        {
            return [Category::Possession];
        }
    }]);
    $user = $this->user;
    $this->actingAs($user)->withAssurance(Assurance::AAL1);

    $this->deleteJson(route('keyring.sessions.destroy-others'))->assertOk();
    $this->putJson(route('user-password.update'), ['current_password' => 'password', 'password' => 'a much longer passphrase', 'password_confirmation' => 'a much longer passphrase'])->assertOk();
});
