<?php

declare(strict_types=1);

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
