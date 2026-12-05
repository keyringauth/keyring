<?php

declare(strict_types=1);

use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Http\Request;
use Keyring\Enums\Assurance;
use Keyring\Exceptions\Refused;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Models\Authenticator;

// Every refusal Keyring decides says why in its JSON, beside the message
// and the errors, so a frontend needn't read the (translated) wording.
beforeEach(function () {
    Keyring::factors([Password::class, Totp::class, WebAuthn::passkeys(), RecoveryCodes::class]);
    $this->freezeSecond();
    $this->user = taylor();
});

it('says a wrong password is invalid credentials', function () {
    $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'wrong'])
        ->assertUnprocessable()
        ->assertExactJson([
            'message' => __('auth.failed'),
            'errors' => ['email' => [__('auth.failed')]],
            'reason' => 'invalid_credentials',
        ]);
});

it('says an attempt the limits refuse is throttled', function () {
    foreach (range(1, 5) as $attempt) {
        $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'wrong'])->assertUnprocessable();
    }

    $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertStatus(429)
        ->assertJsonPath('reason', 'throttled')
        ->assertJsonPath('errors.email.0', fn (string $message) => str_starts_with($message, 'Too many login attempts.'));
});

it('says an account at its cap of failures in a row is locked', function () {
    config(['keyring.limits.consecutive' => 3, 'keyring.limits.per_account' => 100]);

    foreach (range(1, 3) as $attempt) {
        $this->travel(3)->minutes();
        $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'wrong'])->assertUnprocessable();
    }

    $this->travel(3)->minutes();
    $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertStatus(429)
        ->assertExactJson([
            'message' => __('keyring::keyring.locked'),
            'errors' => ['email' => [__('keyring::keyring.locked')]],
            'reason' => 'account_locked',
        ]);
});

it('says a wrong second factor is an invalid proof, and one at its cap is locked', function () {
    config(['keyring.limits.consecutive' => 3, 'keyring.limits.per_account' => 100]);
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();

    foreach (range(1, 3) as $guess) {
        $this->travel(3)->minutes();
        $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertStatus(202);
        $this->postJson(route('keyring.login.verify', 'totp'), ['code' => '000000'])
            ->assertUnprocessable()
            ->assertJsonPath('reason', 'invalid_proof');
    }

    $this->travel(3)->minutes();
    $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertStatus(202);
    $this->postJson(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])
        ->assertStatus(429)
        ->assertJsonPath('reason', 'factor_locked')
        ->assertJsonPath('errors.code.0', __('keyring::keyring.factor_locked'));
});

it('says a wrong current password for a change is an invalid proof, as one for adding a factor is', function () {
    $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
    $new = ['password' => 'a much longer passphrase', 'password_confirmation' => 'a much longer passphrase'];

    $this->putJson(route('user-password.update'), ['current_password' => 'not-the-password', ...$new])
        ->assertUnprocessable()
        ->assertExactJson([
            'message' => __('validation.current_password'),
            'errors' => ['current_password' => [__('validation.current_password')]],
            'reason' => 'invalid_proof',
        ]);

    // One not sent is field validation, which says nothing.
    $this->putJson(route('user-password.update'), $new)
        ->assertUnprocessable()
        ->assertJsonValidationErrors('current_password')
        ->assertJsonMissingPath('reason');
});

it('says a rate limiter on the routes refused as throttled', function () {
    foreach (range(1, 60) as $request) {
        $this->getJson(route('keyring.login.options', 'passkey'))->assertOk();
    }

    $this->getJson(route('keyring.login.options', 'passkey'))
        ->assertStatus(429)
        ->assertHeader('Retry-After')
        ->assertExactJson(['message' => 'Too Many Attempts.', 'reason' => 'throttled']);

    // A page visit gets Laravel's own page.
    $page = $this->get(route('keyring.login.options', 'passkey'))->assertStatus(429);

    expect($page->headers->get('Content-Type'))->not->toContain('json');
});

it('sends a page visit back to the form with the errors alone', function () {
    $this->from('/login')
        ->post('/login', ['email' => 'taylor@example.com', 'password' => 'wrong'])
        ->assertRedirect('/login')
        ->assertSessionHasErrors(['email' => __('auth.failed')]);
});

it('answers json where the app\'s exception handler says to, and leaves the rest to it', function () {
    app(ExceptionHandler::class)->shouldRenderJsonWhen(fn (Request $request) => $request->is('login'));

    // A form post the app answers with JSON.
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'wrong'])
        ->assertUnprocessable()
        ->assertJsonPath('reason', 'invalid_credentials');

    app(ExceptionHandler::class)->shouldRenderJsonWhen(fn () => false);

    // And a JSON request it doesn't.
    $this->from('/login')
        ->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'wrong'])
        ->assertRedirect('/login');
});

it('has no reason to give unless it was given one', function () {
    $refused = Refused::withMessages(['email' => 'Nope.']);

    expect($refused->reason)->toBeNull()
        ->and($refused->render(Request::create('/', 'POST', server: ['HTTP_ACCEPT' => 'application/json'])))->toBeNull();
});
