<?php

declare(strict_types=1);

use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Illuminate\Validation\ValidationException;
use Keyring\Changes\AuthenticatorChanges;
use Keyring\Contracts\SessionRegistry;
use Keyring\Enums\Assurance;
use Keyring\Enums\Category;
use Keyring\Facades\Keyring;
use Keyring\Factors\EmailCode;
use Keyring\Factors\Factor;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\Totp;
use Keyring\Features;
use Keyring\Login\Attempt;
use Keyring\Login\Requirement;
use Keyring\Login\Verification;
use Keyring\Models\Authenticator;
use Keyring\Models\Device;
use Keyring\Notifications\VerificationCode;
use Keyring\Risk\Action;
use Keyring\Risk\Signals\NewDevice;
use Keyring\Sessions\SessionAssurance;
use Keyring\Sessions\Sessions;
use Keyring\Support\Throttle;
use Keyring\Tests\Fixtures\User;

beforeEach(function () {
    Notification::fake();
    Keyring::factors([Password::class, Totp::class, EmailCode::asExtraStep(), RecoveryCodes::class]);

    $this->user = taylor();
});

function emailAuthenticator(User $user): Authenticator
{
    return Authenticator::factory()->for($user, 'authenticatable')->create([
        'factor' => 'email-code',
        'name' => 'Email',
        'secret' => null,
    ]);
}

function sentCode(User $user): string
{
    $code = null;

    Notification::assertSentTo($user, VerificationCode::class, function (VerificationCode $notification) use (&$code) {
        $code = $notification->code;

        return true;
    });

    return $code;
}

it('only sends a code when asked, not when the page is viewed', function () {
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);

    $this->inertia()->get(route('keyring.login.challenge'))
        ->assertJsonPath('props.factor', 'email-code')
        ->assertJsonPath('props.challenge.sent', false)
        ->assertJsonPath('props.authenticator.hint', 't•••@example.com');

    Notification::assertNothingSent();

    $this->post(route('keyring.login.send', 'email-code'))->assertSessionHas('status', 'code-sent');

    $this->inertia()->get(route('keyring.login.challenge'))->assertJsonPath('props.challenge.sent', true);

    $this->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode($this->user)])
        ->assertRedirect('/dashboard');

    $this->assertAuthenticatedAs($this->user);
});

it('sends eight digit codes that expire', function () {
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));
    $this->post(route('keyring.login.send', 'email-code'));

    $code = sentCode($this->user);
    expect($code)->toMatch('/^\d{8}$/');

    $this->travel(9)->minutes();
    $this->post(route('keyring.login.verify', 'email-code'), ['code' => $code]);
    $this->assertAuthenticated();
});

it('rejects an expired code', function () {
    config(['keyring.pending_logins.keep_for' => 3600]);
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));
    $this->post(route('keyring.login.send', 'email-code'));

    $this->travel(11)->minutes();

    $this->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode($this->user)])
        ->assertSessionHasErrors('code');
    $this->assertGuest();
});

it('rejects a code from the second after it expires, though the store keeps it a moment longer', function () {
    config(['keyring.pending_logins.keep_for' => 3600]);
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));

    // Sent late in a second, so the store holds it until late in the second
    // after the one it expires in.
    $this->travelTo(now()->startOfSecond()->addMilliseconds(900));
    $this->post(route('keyring.login.send', 'email-code'));
    $this->travelTo(now()->startOfSecond()->addSeconds(601));

    $this->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode($this->user)])
        ->assertSessionHasErrors('code');
    $this->assertGuest();
});

it('sends no code once the sign in has expired, and sends the browser back to sign in', function () {
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));

    $this->travel(11)->minutes();

    $this->post(route('keyring.login.send', 'email-code'))
        ->assertRedirect(route('login'))
        ->assertSessionHasErrors(['email' => __('keyring::keyring.expired')]);

    Notification::assertNothingSent();
});

it('burns the code after too many wrong guesses', function () {
    config(['keyring.limits.per_account' => 100]);
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));
    $this->post(route('keyring.login.send', 'email-code'));

    foreach (range(1, 5) as $guess) {
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);
    }

    $this->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode($this->user)])
        ->assertSessionHasErrors('code');
    $this->assertGuest();
});

it('keeps counting wrong guesses when a new code is sent', function () {
    config(['keyring.limits.per_account' => 100]);
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));
    $this->post(route('keyring.login.send', 'email-code'));

    foreach (range(1, 4) as $guess) {
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);
    }

    Notification::fake();
    $this->post(route('keyring.login.send', 'email-code'))->assertSessionHas('status', 'code-sent');
    $newest = sentCode($this->user);

    $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000'])
        ->assertSessionHasErrors(['code' => __('keyring::keyring.too_many_codes')]);

    $this->post(route('keyring.login.verify', 'email-code'), ['code' => $newest])
        ->assertSessionHasErrors(['code' => __('keyring::keyring.too_many_codes')]);
    $this->assertGuest();
});

it('still signs in with a new code while guesses are left', function () {
    config(['keyring.limits.per_account' => 100]);
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));
    $this->post(route('keyring.login.send', 'email-code'));

    foreach (range(1, 4) as $guess) {
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000'])
            ->assertSessionHasErrors(['code' => __('keyring::keyring.invalid')]);
    }

    Notification::fake();
    $this->post(route('keyring.login.send', 'email-code'))->assertSessionHasNoErrors();

    $this->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode($this->user)])
        ->assertRedirect('/dashboard');
    $this->assertAuthenticatedAs($this->user);
});

it('does not give guesses back when a code expires', function () {
    config(['keyring.limits.per_account' => 100, 'keyring.pending_logins.keep_for' => 3600]);
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));
    $this->post(route('keyring.login.send', 'email-code'));

    foreach (range(1, 4) as $guess) {
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);
    }

    $this->travel(11)->minutes();
    $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);

    Notification::fake();
    $this->post(route('keyring.login.send', 'email-code'));

    $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000'])
        ->assertSessionHasErrors(['code' => __('keyring::keyring.too_many_codes')]);
    $this->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode($this->user)])
        ->assertSessionHasErrors('code');
    $this->assertGuest();
});

it('makes the user start signing in again once the guesses run out', function () {
    config(['keyring.limits.per_account' => 100]);
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));
    $this->post(route('keyring.login.send', 'email-code'));

    foreach (range(1, 5) as $guess) {
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);
    }

    $this->get(route('keyring.login.challenge'))
        ->assertRedirect(route('login'))
        ->assertSessionHasErrors(['email' => __('keyring::keyring.too_many_codes')]);

    $this->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode($this->user)])
        ->assertRedirect(route('login'))
        ->assertSessionHasErrors('email');

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertRedirect(route('keyring.login.challenge'));

    Notification::fake();
    $this->get(route('keyring.login.challenge'));
    $this->post(route('keyring.login.send', 'email-code'));
    $this->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode($this->user)])->assertRedirect('/dashboard');
});

it('sends no new code once the guesses run out', function () {
    config(['keyring.limits.per_account' => 100]);
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));
    $this->post(route('keyring.login.send', 'email-code'));

    foreach (range(1, 5) as $guess) {
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);
    }

    Notification::fake();

    $this->post(route('keyring.login.send', 'email-code'))
        ->assertRedirect(route('login'))
        ->assertSessionHasErrors(['email' => __('keyring::keyring.too_many_codes')]);

    Notification::assertNothingSent();
    $this->assertGuest();
});

it('takes no other factor once a code has run out of guesses', function () {
    config(['keyring.limits.per_account' => 100]);
    // An account with an authenticator app is only offered a code where the
    // policy says any second step will do.
    Keyring::require(Requirement::steps(2));
    emailAuthenticator($this->user);
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));
    $this->post(route('keyring.login.send', 'email-code'));

    foreach (range(1, 5) as $guess) {
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);
    }

    $this->post(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])
        ->assertSessionHasErrors(['code' => __('keyring::keyring.too_many_codes')]);
    $this->assertGuest();
});

it('keeps counting against the account once the guesses run out', function () {
    config(['keyring.limits.per_account' => 6]);
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));
    $this->post(route('keyring.login.send', 'email-code'));

    foreach (range(1, 5) as $guess) {
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);
    }

    $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000'])
        ->assertSessionHasErrors(['code' => __('keyring::keyring.too_many_codes')]);

    $this->postJson(route('keyring.login.verify', 'email-code'), ['code' => '00000000'])->assertStatus(429);
});

it('restarts a step-up when its code runs out of guesses', function () {
    config(['keyring.limits.per_account' => 100]);
    emailAuthenticator($this->user);
    $this->actingAs($this->user)->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());

    // A code alone confirms nothing, so the step-up is one that asks for it
    // beside the password: adding a sign-in method.
    $this->post(route('keyring.authenticators.store', 'totp'))->assertRedirect(route('keyring.confirm.challenge'));
    $this->inertia()->get(route('keyring.confirm.challenge', 'email-code'))->assertOk();
    $this->post(route('keyring.confirm.send', 'email-code'));

    foreach (range(1, 5) as $guess) {
        $this->post(route('keyring.confirm.verify', 'email-code'), ['code' => '00000000']);
    }

    $this->inertia()->get(route('keyring.confirm.challenge', 'email-code'))
        ->assertRedirect(route('keyring.confirm.challenge'))
        ->assertSessionHasErrors(['password' => __('keyring::keyring.too_many_codes')]);

    Notification::fake();
    $this->post(route('keyring.authenticators.store', 'totp'))->assertRedirect(route('keyring.confirm.challenge'));
    $this->inertia()->get(route('keyring.confirm.challenge', 'email-code'))->assertOk();
    $this->post(route('keyring.confirm.send', 'email-code'));
    $this->post(route('keyring.confirm.verify', 'email-code'), ['code' => sentCode($this->user)])->assertSessionHasNoErrors();
});

it('replaces the old code when resending', function () {
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));

    $this->post(route('keyring.login.send', 'email-code'));
    $first = sentCode($this->user);
    Notification::fake();
    $this->post(route('keyring.login.send', 'email-code'));
    $second = sentCode($this->user);

    $this->post(route('keyring.login.verify', 'email-code'), ['code' => $first])->assertSessionHasErrors('code');
    $this->post(route('keyring.login.verify', 'email-code'), ['code' => $second])->assertRedirect('/dashboard');
});

it('limits how often codes are sent', function () {
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->get(route('keyring.login.challenge'));

    foreach (range(1, 3) as $send) {
        $this->post(route('keyring.login.send', 'email-code'))->assertSessionHasNoErrors();
    }

    $this->post(route('keyring.login.send', 'email-code'))->assertSessionHasErrors('code');
});

it('does not send more codes for a new sign in', function () {
    emailAuthenticator($this->user);

    foreach (range(1, 3) as $send) {
        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->post(route('keyring.login.send', 'email-code'))->assertSessionHasNoErrors();
    }

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->post(route('keyring.login.send', 'email-code'))->assertSessionHasErrors('code');
    Notification::assertSentToTimes($this->user, VerificationCode::class, 3);

    $this->travel(11)->minutes();
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->post(route('keyring.login.send', 'email-code'))->assertSessionHasNoErrors();
});

/**
 * A browser the user has signed in from, as its device cookie names it.
 */
function knownBrowserOf(User $user, string $token): Device
{
    $device = Keyring::deviceModel()::make(['token_hash' => Keyring::deviceModel()::hashToken($token), 'first_seen_at' => now()->subDay(), 'last_seen_at' => now()->subDay()]);
    $device->authenticatable()->associate($user);
    $device->save();

    return $device;
}

/**
 * Sign ins from browsers nobody has signed in from, by someone who knows
 * the password but can't read the inbox, until the account's codes for them
 * are used up.
 */
function useUpCodesElsewhere(): void
{
    foreach (range(1, 3) as $send) {
        test()->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        test()->post(route('keyring.login.send', 'email-code'))->assertSessionHasNoErrors();
    }

    test()->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    test()->post(route('keyring.login.send', 'email-code'))->assertSessionHasErrors('code');
}

/**
 * Sign in with the password alone, before the account asks for anything
 * more, and sign out again: the browser keeps what the sign in gave it.
 * Returns the proof a sign in gives with devices off.
 */
function finishSignInWithoutDevices(): string
{
    $proof = test()->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertRedirect('/dashboard')
        ->getCookie('known_browser')
        ->getValue();
    test()->post('/logout');
    test()->flushSession();

    return $proof;
}

function withoutDevices(): void
{
    withFeatures(array_values(array_diff(config('keyring.features'), [Features::devices()])));
}

it('gives every browser the owner has signed in from one bucket of codes, apart from everyone else\'s', function () {
    emailAuthenticator($this->user);
    knownBrowserOf($this->user, $phone = str_repeat('a', 40));
    knownBrowserOf($this->user, $laptop = str_repeat('b', 40));

    useUpCodesElsewhere();

    foreach (range(1, 3) as $send) {
        $this->withCookie('known_device', $phone)->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->withCookie('known_device', $phone)->post(route('keyring.login.send', 'email-code'))->assertSessionHasNoErrors();
    }

    $this->withCookie('known_device', $phone)->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode($this->user)])
        ->assertRedirect('/dashboard');

    // One bucket for them all: whoever can sign in can make more devices.
    $this->post('/logout');
    $this->flushSession();
    $this->withCookie('known_device', $laptop)->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->withCookie('known_device', $laptop)->post(route('keyring.login.send', 'email-code'))->assertSessionHasErrors('code');

    Notification::assertSentToTimes($this->user, VerificationCode::class, 6);
});

it('counts a device cookie that\'s someone else\'s, forgotten or signed out with everyone else', function () {
    emailAuthenticator($this->user);
    knownBrowserOf(taylor(['email' => 'abigail@example.com']), $theirs = str_repeat('a', 40));
    knownBrowserOf($this->user, $forgotten = str_repeat('b', 40));
    knownBrowserOf($this->user, $revoked = str_repeat('c', 40))->forceFill(['revoked_at' => now()])->save();
    app(Throttle::class)->forgetBrowsers($this->user);
    knownBrowserOf($this->user, $revoked2 = str_repeat('d', 40))->forceFill(['revoked_at' => now(), 'last_seen_at' => now()->addSecond()])->save();

    useUpCodesElsewhere();

    foreach ([$theirs, $forgotten, $revoked, $revoked2] as $token) {
        $this->withCookie('known_device', $token)->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->withCookie('known_device', $token)->post(route('keyring.login.send', 'email-code'))->assertSessionHasErrors('code');
    }
});

it('stops counting a device as known once a step it signed in without is added, and leaves it trusted', function () {
    $device = knownBrowserOf($this->user, $phone = str_repeat('a', 40));
    $device->forceFill(['trusted_until' => now()->addMonth()])->save();
    $this->travel(1)->second();
    app(AuthenticatorChanges::class)->add($this->user, Keyring::factor('email-code'), Authenticator::factory()->emailCode()->make());

    expect($device->fresh()->trusted_until)->not->toBeNull();

    useUpCodesElsewhere();

    $this->withCookie('known_device', $phone)->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->withCookie('known_device', $phone)->post(route('keyring.login.send', 'email-code'))->assertSessionHasErrors('code');
});

describe('with devices off', function () {
    beforeEach(fn () => withoutDevices());

    it('gives a browser that finished a sign in the known bucket, one shared by them all', function () {
        $first = finishSignInWithoutDevices();
        $second = finishSignInWithoutDevices();
        emailAuthenticator($this->user);

        useUpCodesElsewhere();

        foreach (range(1, 3) as $send) {
            $this->withCookie('known_browser', $first)->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
            $this->withCookie('known_browser', $first)->post(route('keyring.login.send', 'email-code'))->assertSessionHasNoErrors();
        }

        $this->withCookie('known_browser', $first)->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode($this->user)])
            ->assertRedirect('/dashboard');

        $this->post('/logout');
        $this->flushSession();
        $this->withCookie('known_browser', $second)->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->withCookie('known_browser', $second)->post(route('keyring.login.send', 'email-code'))->assertSessionHasErrors('code');
    });

    it('takes a sign in\'s proof only for its own account, from before its browsers were forgotten, and never a made-up one', function () {
        taylor(['email' => 'abigail@example.com']);
        $theirs = $this->post('/login', ['email' => 'abigail@example.com', 'password' => 'password'])->getCookie('known_browser')->getValue();
        $this->post('/logout');
        $this->flushSession();
        $forgotten = finishSignInWithoutDevices();
        $this->travel(1)->second();
        app(Throttle::class)->forgetBrowsers($this->user);
        $this->travel(1)->second();
        $made = Crypt::encryptString('{"account":"user:someone","at":1}');
        emailAuthenticator($this->user);

        useUpCodesElsewhere();

        foreach ([$theirs, $forgotten, $made, 'not encrypted'] as $proof) {
            $this->withCookie('known_browser', $proof)->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
            $this->withCookie('known_browser', $proof)->post(route('keyring.login.send', 'email-code'))->assertSessionHasErrors('code');
        }
    });

    it('stops counting a browser as known once a step it signed in without is added', function () {
        $proof = finishSignInWithoutDevices();
        $this->travel(1)->second();
        app(AuthenticatorChanges::class)->add($this->user, Keyring::factor('email-code'), Authenticator::factory()->emailCode()->make());

        useUpCodesElsewhere();

        $this->withCookie('known_browser', $proof)->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->withCookie('known_browser', $proof)->post(route('keyring.login.send', 'email-code'))->assertSessionHasErrors('code');
    });

    it('gives nothing to a sign in that hasn\'t finished', function () {
        emailAuthenticator($this->user);

        expect($this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->getCookie('known_browser'))->toBeNull();
    });
});

it('keeps codes for a step-up, which is signed in already, whatever sign ins elsewhere have used up', function () {
    emailAuthenticator($this->user);

    useUpCodesElsewhere();

    $this->actingAs($this->user)->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());
    $this->post(route('keyring.authenticators.store', 'totp'))->assertRedirect(route('keyring.confirm.challenge'));
    $this->post(route('keyring.confirm.send', 'email-code'))->assertSessionHasNoErrors();
});

it('counts every enrollment\'s codes in one bucket, whichever browser asks, apart from sign ins', function () {
    knownBrowserOf($this->user, $phone = str_repeat('a', 40));
    $this->actingAs($this->user)->withAssurance(Assurance::AAL1);

    foreach (range(1, 3) as $send) {
        $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();
    }

    $this->withCookie('known_device', $phone)->postJson(route('keyring.authenticators.store', 'email-code'))->assertTooManyRequests();
    Notification::assertSentToTimes($this->user, VerificationCode::class, 3);

    // Sign ins have their own.
    emailAuthenticator($this->user);
    Auth::logout();
    $this->flushSession();
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->post(route('keyring.login.send', 'email-code'))->assertSessionHasNoErrors();
});

it('counts the code it refuses, so sends at once never get past the limit', function () {
    config(['keyring.limits.codes' => 1]);
    $throttle = app(Throttle::class);

    $throttle->sending('email-code', $this->user);

    expect(fn () => $throttle->sending('email-code', $this->user))->toThrow(ValidationException::class)
        ->and(app(RateLimiter::class)->attempts('keyring-send:'.sha1('email-code|user:'.$this->user->getMorphClass().':'.$this->user->getKey())))->toBe(2);
});

it('limits how often starting an enrollment sends a code', function () {
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);

    foreach (range(1, 3) as $send) {
        $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();
    }

    $this->postJson(route('keyring.authenticators.store', 'email-code'))
        ->assertTooManyRequests()
        ->assertJsonValidationErrors('code');
    Notification::assertSentToTimes($this->user, VerificationCode::class, 3);

    $this->postJson(route('keyring.authenticators.store', 'totp'), ['password' => 'password'])->assertOk();
});

it('enrolls email codes by confirming a sent code', function () {
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);

    $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk()->assertJsonPath('enrollment.sent', true);

    $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => sentCode($this->user)])
        ->assertOk()
        ->assertJsonPath('authenticator.name', 'Email');

    expect($this->user->keyring->refresh()->of('email-code'))->toHaveCount(1);
});

it('warns that someone may be signed in when a code to add the address was not asked for', function () {
    $this->actingAs($this->user)->withAssurance(Assurance::AAL1)
        ->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();

    $enrolling = renderedMail(Notification::sent($this->user, VerificationCode::class)->sole()->toMail($this->user));

    expect($enrolling['text'])->toContain('If you didn\'t ask to add this email as a sign-in method, someone may be signed in to your account.')
        ->not->toContain('If you didn\'t try to sign in');
});

// Mail apps that offer to copy or fill in a code guess where it is. What they
// go by isn't published, so the email does what they all seem to look for:
// one run of digits beside the word "code", and a plain-text part that says
// the same. The subject leaves it out, as mail logs keep subjects.
it('puts the code where mail apps look for one, and not in the subject', function () {
    config(['app.name' => 'Acme']); // "Laravel" gets the framework's logo
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->post(route('keyring.login.send', 'email-code'));

    $code = sentCode($this->user);
    $message = Notification::sent($this->user, VerificationCode::class)->sole()->toMail($this->user);
    $mail = renderedMail($message);

    expect($message->subject)->toBe('Your verification code')
        ->and($mail['text'])->toContain("Your verification code is {$code}")
        ->and($mail['html'])->toContain("Your verification code is {$code}")->not->toContain('<img');
});

it('burns the enrollment code after too many wrong guesses', function () {
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();

    foreach (range(1, 5) as $guess) {
        $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => '00000000'])->assertUnprocessable();
    }

    $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => sentCode($this->user)])->assertUnprocessable();

    expect($this->user->keyring->refresh()->of('email-code'))->toBeEmpty();
});

it('keeps counting enrollment guesses when the enrollment starts again', function () {
    $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
    $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();

    foreach (range(1, 4) as $guess) {
        $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => '00000000'])->assertUnprocessable();
    }

    Notification::fake();
    $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();
    $newest = sentCode($this->user);

    $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => '00000000'])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['code' => __('keyring::keyring.enrollment_too_many_codes')]);
    $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => $newest])->assertUnprocessable();

    Notification::fake();
    $this->postJson(route('keyring.authenticators.store', 'email-code'))
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['code' => __('keyring::keyring.enrollment_too_many_codes')]);
    Notification::assertNothingSent();

    expect($this->user->keyring->refresh()->of('email-code'))->toBeEmpty();
});

it('enrolls with a new code while guesses are left', function () {
    $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
    $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();

    foreach (range(1, 4) as $guess) {
        $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => '00000000'])->assertUnprocessable();
    }

    Notification::fake();
    $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();
    $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => sentCode($this->user)])->assertOk();

    expect($this->user->keyring->refresh()->of('email-code'))->toHaveCount(1);
});

it('lets a used up enrollment start afresh once its 15 minutes have passed', function () {
    $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
    $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();

    foreach (range(1, 5) as $guess) {
        $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => '00000000'])->assertUnprocessable();
    }

    $this->travel(16)->minutes();
    $this->withAssurance(Assurance::AAL1);

    Notification::fake();
    $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();
    $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => sentCode($this->user)])->assertOk();
});

it('only takes email codes as a second factor when the app accepts the risk', function () {
    Keyring::factors([Password::class, EmailCode::class]);

    expect(fn () => Keyring::registered())->toThrow(InvalidArgumentException::class, 'EmailCode::asExtraStep()');
});

it('refuses a code shorter than six digits, the least that resists guessing', function (int $length) {
    EmailCode::asExtraStep(length: $length);
})->with([1, 5])->throws(LogicException::class, 'Keyring refuses codes shorter than 6 digits');

it('refuses a code that lasts longer than ten minutes', function (string $expireAfter) {
    EmailCode::asExtraStep(expireAfter: $expireAfter);
})->with(['601', '11m', '30d'])->throws(LogicException::class, 'Keyring refuses a code that lasts longer than 600 seconds');

it('refuses a code that lasts no time at all', function () {
    EmailCode::asExtraStep(expireAfter: '0s');
})->throws(LogicException::class, 'or no time at all');

it('takes six digits and ten minutes, the edges of what it allows', function () {
    Keyring::factors([Password::class, EmailCode::asExtraStep(length: 6, expireAfter: '10m')]);

    expect(Keyring::registered()->keys()->all())->toBe(['password', 'email-code']);
});

// Laravel's "cookie" session driver keeps the session in the browser, which
// can send back an earlier copy of it. A code's state is kept on the server,
// so what the copy says about a code changes nothing.
describe('a browser that sends back an earlier copy of its session', function () {
    beforeEach(function () {
        config(['keyring.limits.per_account' => 100]);
    });

    it('cannot sign in with a code a second time', function () {
        emailAuthenticator($this->user);
        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->post(route('keyring.login.send', 'email-code'));
        $code = sentCode($this->user);
        $unspent = session()->all();

        $this->post(route('keyring.login.verify', 'email-code'), ['code' => $code])->assertRedirect('/dashboard');
        $this->post('/logout');

        sendBackSession($unspent);

        $this->post(route('keyring.login.verify', 'email-code'), ['code' => $code])
            ->assertSessionHasErrors(['code' => __('keyring::keyring.invalid')]);
        $this->assertGuest();
    });

    it('cannot confirm with a code a second time', function () {
        emailAuthenticator($this->user);
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());

        // A code alone confirms nothing, so the step-up is one that asks for
        // it beside the password: adding a sign-in method.
        $this->post(route('keyring.authenticators.store', 'totp'))->assertRedirect(route('keyring.confirm.challenge'));
        $this->post(route('keyring.confirm.send', 'email-code'));
        $code = sentCode($this->user);
        $unspent = session()->all();

        $this->post(route('keyring.confirm.verify', 'email-code'), ['code' => $code])->assertSessionHasNoErrors();

        sendBackSession($unspent);

        $this->actingAs($this->user)->post(route('keyring.confirm.verify', 'email-code'), ['code' => $code])
            ->assertSessionHasErrors(['code' => __('keyring::keyring.invalid')]);
    });

    it('cannot enroll with a code a second time', function () {
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
        $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();
        $code = sentCode($this->user);
        $unspent = session()->all();

        $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => $code])->assertOk();
        $record = session(Sessions::KEY);
        // Removed again, with the recovery codes that came with it.
        Authenticator::query()->delete();
        $this->user->keyring->refresh();

        // Adding it moved the session to a new record, which signs the copy out.
        sendBackSession($unspent);

        $this->actingAs($this->user)->withAssurance(Assurance::AAL1)
            ->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => $code])
            ->assertUnauthorized();

        sendBackSessionOnItsRecord($unspent, $record);

        $this->actingAs($this->user)->withAssurance(Assurance::AAL1)
            ->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => $code])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['code' => __('keyring::keyring.invalid')]);

        expect($this->user->keyring->refresh()->of('email-code'))->toBeEmpty();
    });

    it('does not get its wrong guesses back', function () {
        emailAuthenticator($this->user);
        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->post(route('keyring.login.send', 'email-code'));
        $code = sentCode($this->user);
        $unguessed = session()->all();

        foreach (range(1, 4) as $guess) {
            $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000'])
                ->assertSessionHasErrors(['code' => __('keyring::keyring.invalid')]);
        }

        sendBackSession($unguessed);

        $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000'])
            ->assertSessionHasErrors(['code' => __('keyring::keyring.too_many_codes')]);

        sendBackSession($unguessed);

        $this->post(route('keyring.login.verify', 'email-code'), ['code' => $code])
            ->assertSessionHasErrors(['code' => __('keyring::keyring.too_many_codes')]);
        $this->assertGuest();
    });

    it('is sent no new code once the guesses have run out', function () {
        emailAuthenticator($this->user);
        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->post(route('keyring.login.send', 'email-code'));
        $unguessed = session()->all();

        foreach (range(1, 5) as $guess) {
            $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);
        }

        sendBackSession($unguessed);
        Notification::fake();

        $this->post(route('keyring.login.send', 'email-code'))
            ->assertRedirect(route('login'))
            ->assertSessionHasErrors(['email' => __('keyring::keyring.too_many_codes')]);

        Notification::assertNothingSent();
    });

    it('cannot use a code that a newer one replaced', function () {
        emailAuthenticator($this->user);
        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->post(route('keyring.login.send', 'email-code'));
        $first = sentCode($this->user);
        $beforeResend = session()->all();

        Notification::fake();
        $this->post(route('keyring.login.send', 'email-code'));
        $second = sentCode($this->user);

        sendBackSession($beforeResend);

        $this->post(route('keyring.login.verify', 'email-code'), ['code' => $first])->assertSessionHasErrors('code');
        $this->assertGuest();

        $this->post(route('keyring.login.verify', 'email-code'), ['code' => $second])->assertRedirect('/dashboard');
    });

    it('does not get its wrong enrollment guesses back', function () {
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
        $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();
        $code = sentCode($this->user);
        $unguessed = session()->all();

        foreach (range(1, 5) as $guess) {
            $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => '00000000'])->assertUnprocessable();
        }

        sendBackSession($unguessed);

        $this->actingAs($this->user)->withAssurance(Assurance::AAL1)
            ->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => $code])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['code' => __('keyring::keyring.enrollment_too_many_codes')]);

        expect($this->user->keyring->refresh()->of('email-code'))->toBeEmpty();
    });

    it('finds nothing of a code in the session to send back', function () {
        emailAuthenticator($this->user);
        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->post(route('keyring.login.send', 'email-code'));
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);

        $attempt = json_decode(Crypt::decryptString(session('keyring.attempt.login')), true);

        expect($attempt['state'])->toBe([]);
    });
});

// NIST SP 800-63B-4 doesn't take email as an authenticator (Sec. 3.1.3.1),
// so a code is a step an app may ask for and never a second factor.
describe('a step, not a factor', function () {
    beforeEach(function () {
        Route::middleware(['web', 'auth', 'keyring:aal2'])->get('/billing', fn () => 'billing');
        config(['keyring.enrollment_url' => '/settings/security']);
    });

    /**
     * Sign in with the password and the code emailed for it.
     */
    function signInWithEmailedCode(array $extra = []): TestResponse
    {
        test()->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertRedirect(route('keyring.login.challenge'));
        test()->post(route('keyring.login.send', 'email-code'));

        return test()->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode(test()->user), ...$extra]);
    }

    it('leaves a session that proved a password and a code at aal1', function () {
        emailAuthenticator($this->user);

        signInWithEmailedCode()->assertRedirect('/dashboard');

        expect(app(SessionAssurance::class)->level())->toBe(Assurance::AAL1)
            ->and(app(SessionRegistry::class)->forUser($this->user)->sole()->assurance)->toBe(Assurance::AAL1);
    });

    it('doesn\'t let a code satisfy keyring:aal2, and sends the user to add a real second factor', function () {
        emailAuthenticator($this->user);
        signInWithEmailedCode();

        $this->get('/billing')->assertRedirect('/settings/security')->assertSessionHas('status', 'enroll-first');
        $this->getJson('/billing')->assertForbidden()->assertJsonPath('status', 'enroll-first');
    });

    it('doesn\'t count as a second factor for the account', function () {
        emailAuthenticator($this->user);
        $keyring = $this->user->keyring;

        expect($keyring->hasSecondFactor())->toBeFalse()
            ->and($keyring->has(Category::Possession))->toBeFalse()
            ->and($keyring->has(Category::Address))->toBeTrue()
            ->and($keyring->canMeet(Requirement::aal2()))->toBeFalse()
            ->and($keyring->canMeet(Requirement::steps(2)))->toBeTrue()
            ->and($keyring->hasFactorToRecover())->toBeFalse();
    });

    it('refuses an account with only a code where the policy asks for two factors outright', function () {
        Keyring::require(Requirement::aal2());
        emailAuthenticator($this->user);

        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);

        $this->get(route('keyring.login.challenge'))
            ->assertRedirect('/login')
            ->assertSessionHasErrors(['email' => __('keyring::keyring.unavailable')]);
        $this->assertGuest();
    });

    it('signs in with a password and a code where the policy asks for two steps', function () {
        Keyring::require(Requirement::steps(2));
        emailAuthenticator($this->user);

        signInWithEmailedCode()->assertRedirect('/dashboard');

        expect(app(SessionAssurance::class)->level())->toBe(Assurance::AAL1);
    });

    it('isn\'t offered at sign in to an account that has a real second factor', function () {
        emailAuthenticator($this->user);
        Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();

        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);

        $this->inertia()->get(route('keyring.login.challenge'))
            ->assertJsonPath('props.factor', 'totp')
            ->assertJsonPath('props.alternatives', []);

        $this->post(route('keyring.login.send', 'email-code'))->assertNotFound();
    });

    it('is asked for when risk wants more of an account with nothing stronger', function () {
        Keyring::require(Requirement::aal1());
        Keyring::risk()->signals([NewDevice::class])->respond(fn () => Action::stepUp());
        emailAuthenticator($this->user);

        signInWithEmailedCode()->assertRedirect('/dashboard');
    });

    it('doesn\'t earn trust for the device, or offer to', function () {
        emailAuthenticator($this->user);
        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);

        $this->inertia()->get(route('keyring.login.challenge'))->assertJsonPath('props.canTrustDevice', false);
        $this->post(route('keyring.login.send', 'email-code'));
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => sentCode($this->user), 'trust' => true])
            ->assertRedirect('/dashboard');

        expect(Device::sole()->isTrusted())->toBeFalse();
    });

    it('comes with no recovery codes, and can\'t be given any', function () {
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1);

        $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();
        $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => sentCode($this->user)])
            ->assertOk()
            ->assertJsonMissingPath('recoveryCodes');

        $email = $this->user->keyring->refresh()->of('email-code')->sole();

        $this->verifiedWith($email)->postJson(route('keyring.authenticators.store', 'recovery'))->assertOk();
        $this->postJson(route('keyring.authenticators.confirm', 'recovery'))
            ->assertJsonValidationErrors(['authenticator' => __('keyring::keyring.recovery_needs_second_factor')]);

        expect($this->user->keyring->refresh()->of('recovery'))->toBeEmpty();
    });

    it('asks an account with only a code for it before adding a real second factor, which it can', function () {
        emailAuthenticator($this->user);
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());

        $this->postJson(route('keyring.authenticators.store', 'totp'))->assertStatus(423);

        // The password alone isn't what signing in asks of this account.
        $this->post(route('keyring.confirm.verify', 'password'), ['password' => 'password'])
            ->assertRedirect(route('keyring.confirm.challenge'));
        $this->post(route('keyring.confirm.send', 'email-code'));
        $this->post(route('keyring.confirm.verify', 'email-code'), ['code' => sentCode($this->user)])->assertSessionHasNoErrors();

        $secret = $this->postJson(route('keyring.authenticators.store', 'totp'), ['password' => 'password'])->assertOk()->json('enrollment.secret');
        $response = $this->postJson(route('keyring.authenticators.confirm', 'totp'), ['code' => totpCode($secret)])->assertOk();

        expect($response->json('recoveryCodes'))->toHaveCount(8)
            ->and($this->user->keyring->refresh()->hasSecondFactor())->toBeTrue();
    });

    it('doesn\'t stand in for the possession factor a fresh verification asks of an account that has one', function () {
        emailAuthenticator($this->user);
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());

        $this->post(route('keyring.authenticators.store', 'totp'))->assertRedirect(route('keyring.confirm.challenge'));

        $this->inertia()->get(route('keyring.confirm.challenge'))
            ->assertJsonPath('props.factor', 'totp')
            ->assertJsonPath('props.alternatives.0.factor', 'password')
            ->assertJsonMissingPath('props.alternatives.1');

        $this->post(route('keyring.confirm.send', 'email-code'))->assertNotFound();

        $this->post(route('keyring.confirm.verify', 'password'), ['password' => 'password']);
        $this->post(route('keyring.confirm.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertSessionHasNoErrors();
        $this->post(route('keyring.authenticators.store', 'totp'), ['password' => 'password'])->assertSessionHas('status', 'enrollment-started');
    });

    it('takes the recovery codes with it when the last real second factor is removed', function () {
        emailAuthenticator($this->user);
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
        Authenticator::factory()->recoveryCodes()->for($this->user, 'authenticatable')->create();
        Keyring::withoutProtection(fn () => $this->user->update(['password' => 'a long enough passphrase']));

        $this->actingAs($this->user)->verifiedWith($totp)
            ->deleteJson(route('keyring.authenticators.destroy', $totp->id), ['password' => 'a long enough passphrase'])
            ->assertOk();

        expect($this->user->keyring->refresh()->all()->pluck('factor')->all())->toBe(['password', 'email-code']);
    });

    it('asks an account left with a code and recovery codes for the emailed code, not a recovery code', function () {
        emailAuthenticator($this->user);
        Authenticator::factory()->recoveryCodes()->for($this->user, 'authenticatable')->create();

        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);

        // A recovery code is a factor, so it will do in the code's place.
        $this->inertia()->get(route('keyring.login.challenge'))
            ->assertJsonPath('props.factor', 'email-code')
            ->assertJsonPath('props.alternatives.0.factor', 'recovery');
    });

    it('lets a custom factor say the same about itself', function () {
        Keyring::factors([Password::class, Totp::class, MagicWord::class]);
        Authenticator::factory()->for($this->user, 'authenticatable')->create(['factor' => 'magic-word', 'name' => 'Magic word', 'secret' => 'please']);

        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertRedirect(route('keyring.login.challenge'));
        $this->post(route('keyring.login.verify', 'magic-word'), ['code' => 'please'])->assertRedirect('/dashboard');

        expect(app(SessionAssurance::class)->level())->toBe(Assurance::AAL1)
            ->and($this->user->keyring->hasSecondFactor())->toBeFalse();
    });
});

it('sends no sign-in link, and has no page or button for one, unless the factor asks for it', function () {
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->post(route('keyring.login.send', 'email-code'));

    expect(Notification::sent($this->user, VerificationCode::class)->sole()->url)->toBeNull();

    $this->get(route('keyring.login.link', ['token' => 'anything']))->assertNotFound();
    $this->post(route('keyring.login.link.store'), ['code' => sentCode($this->user)])->assertNotFound();
    $this->assertGuest();
});

// A sign in's email only skips deliver() when it carries a link, which needs
// the attempt deliver() isn't given.
it('still sends a sign in\'s code through a subclass\'s own deliver() without a link', function () {
    $factor = new class(true) extends EmailCode
    {
        /** @var list<string> */
        public static array $delivered = [];

        protected function deliver(Authenticatable&Model $user, Authenticator $authenticator, string $code): void
        {
            self::$delivered[] = $code;
        }
    };
    Keyring::factors([Password::class, $factor, RecoveryCodes::class]);
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->post(route('keyring.login.send', 'email-code'));

    expect($factor::$delivered)->toHaveCount(1);
    Notification::assertNothingSent();
});

// With a link, the email needs the attempt, which deliver() isn't given, so
// a subclass overrides deliverFor() to change it (UPGRADE.md says so).
it('sends a sign in\'s email with a link itself, not through a subclass\'s deliver()', function () {
    $factor = new class(true) extends EmailCode
    {
        /** @var list<string> */
        public static array $delivered = [];

        protected function deliver(Authenticatable&Model $user, Authenticator $authenticator, string $code): void
        {
            self::$delivered[] = $code;
        }
    };
    Keyring::factors([Password::class, $factor->withLink(), RecoveryCodes::class]);
    emailAuthenticator($this->user);
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    $this->post(route('keyring.login.send', 'email-code'));

    expect($factor::$delivered)->toBe([])
        ->and(Notification::sent($this->user, VerificationCode::class)->sole()->url)->toContain('/login/challenge/email-code/link?token=');
});

// EmailCode::withLink(): a button in the email that does what typing the code
// does, in the browser that started the sign in, and nowhere else.
describe('a sign-in link', function () {
    beforeEach(function () {
        $this->freezeSecond(); // the props' expiresAt is to the second
        config(['keyring.limits.per_account' => 100]);
        Keyring::factors([Password::class, Totp::class, EmailCode::asExtraStep()->withLink(), RecoveryCodes::class]);
        emailAuthenticator($this->user);

        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->post(route('keyring.login.send', 'email-code'));
    });

    /**
     * The link in the latest email, and the code beside it.
     *
     * @return array{string, string}
     */
    function sentLink(User $user): array
    {
        $notification = Notification::sent($user, VerificationCode::class)->last();

        return [(string) $notification->url, $notification->code];
    }

    /**
     * The same request from a browser with none of this one's session.
     */
    function elsewhere(Closure $request): mixed
    {
        $session = session()->all();
        sendBackSession([]);

        try {
            return $request();
        } finally {
            sendBackSession($session);
        }
    }

    it('comes in the same email as the code, as a button beside it', function () {
        [$link, $code] = sentLink($this->user);
        $mail = renderedMail(Notification::sent($this->user, VerificationCode::class)->sole()->toMail($this->user));

        expect($link)->toStartWith(route('keyring.login.link').'?token=')
            ->and($mail['text'])->toContain("Your verification code is {$code}")->toContain($link)->toContain('only works in the browser where you started signing in. Anywhere else, type the code in that browser instead.')
            ->and($mail['html'])->toContain('>Sign in</a>')->toContain(e($link));
    });

    it('changes nothing when it\'s only opened, as a mail scanner does', function () {
        [$link, $code] = sentLink($this->user);

        foreach (range(1, 3) as $scan) {
            elsewhere(fn () => $this->getJson($link)
                ->assertOk()
                ->assertJsonPath('page', 'sign-in-link')
                ->assertJsonPath('props.code', null)
                ->assertJsonPath('props.sameBrowser', false));
        }

        $this->getJson($link)->assertOk()->assertJsonPath('props.sameBrowser', true);

        $this->assertGuest();
        expect(loggedTypes())->not->toContain('signed_in');

        $this->post(route('keyring.login.verify', 'email-code'), ['code' => $code])->assertRedirect('/dashboard');
    });

    it('signs in with the page\'s button in the browser that started', function () {
        [$link, $code] = sentLink($this->user);

        $this->getJson($link)
            ->assertJsonPath('props.sameBrowser', true)
            ->assertJsonPath('props.code', $code)
            ->assertJsonPath('props.url', '/login/challenge/email-code/link')
            ->assertJsonPath('props.expiresAt', now()->addMinutes(10)->toAtomString());

        $this->post('/login/challenge/email-code/link', ['code' => $code])->assertRedirect('/dashboard');

        $this->assertAuthenticatedAs($this->user);
        expect(loggedTypes())->toContain('signed_in');
    });

    // Scanners keep the pages they open, and some publish them, so the page
    // anywhere else asks for the code from the email rather than showing it.
    it('neither shows the code nor signs in, in another browser', function () {
        [$link, $code] = sentLink($this->user);

        elsewhere(function () use ($link, $code) {
            $this->getJson($link)
                ->assertExactJson([
                    'page' => 'sign-in-link',
                    'props' => ['code' => null, 'sameBrowser' => false, 'url' => null, 'expiresAt' => now()->addMinutes(10)->toAtomString()],
                ]);

            $this->post('/login/challenge/email-code/link', ['code' => $code])
                ->assertRedirect(route('login'))
                ->assertSessionHasErrors(['email' => __('keyring::keyring.expired')]);

            $this->assertGuest();
        });

        $this->post(route('keyring.login.verify', 'email-code'), ['code' => $code])->assertRedirect('/dashboard');
    });

    it('neither shows the code nor signs in, in a browser that\'s signed in already, such as a phone', function () {
        [$link] = sentLink($this->user);

        elsewhere(fn () => $this->actingAs($this->user)->getJson($link)
            ->assertJsonPath('props.code', null)
            ->assertJsonPath('props.sameBrowser', false)
            ->assertJsonPath('props.expiresAt', now()->addMinutes(10)->toAtomString()));
    });

    it('won\'t finish a sign in another browser has under way for the same account', function () {
        [$link, $code] = sentLink($this->user);

        // Someone else with the password, waiting for the owner to press it.
        elsewhere(function () use ($link, $code) {
            $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertRedirect(route('keyring.login.challenge'));

            $this->getJson($link)->assertJsonPath('props.sameBrowser', false)->assertJsonPath('props.expiresAt', null);

            $this->post('/login/challenge/email-code/link', ['code' => $code])
                ->assertSessionHasErrors(['code' => __('keyring::keyring.invalid')]);
            $this->assertGuest();
        });
    });

    // Its code only finishes the attempt it was sent for, so asking for it to
    // be typed into the new one would only use up a guess.
    it('has ended for a browser that started signing in again', function () {
        [$link] = sentLink($this->user);

        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertRedirect(route('keyring.login.challenge'));

        $this->getJson($link)->assertExactJson([
            'page' => 'sign-in-link',
            'props' => ['code' => null, 'sameBrowser' => false, 'url' => null, 'expiresAt' => null],
        ]);
    });

    it('works once', function () {
        [$link, $code] = sentLink($this->user);

        $this->post('/login/challenge/email-code/link', ['code' => $code])->assertRedirect('/dashboard');
        $this->post('/logout');

        $this->getJson($link)
            ->assertJsonPath('props.code', null)
            ->assertJsonPath('props.sameBrowser', false)
            ->assertJsonPath('props.expiresAt', null);
    });

    it('stops working once the code is typed', function () {
        [$link, $code] = sentLink($this->user);

        $this->post(route('keyring.login.verify', 'email-code'), ['code' => $code])->assertRedirect('/dashboard');

        elsewhere(fn () => $this->getJson($link)->assertJsonPath('props.expiresAt', null));
    });

    it('uses the code up, so it can\'t be typed afterwards', function () {
        [, $code] = sentLink($this->user);
        $unspent = session()->all();

        $this->post('/login/challenge/email-code/link', ['code' => $code])->assertRedirect('/dashboard');
        $this->post('/logout');

        sendBackSession($unspent);

        $this->post(route('keyring.login.verify', 'email-code'), ['code' => $code])
            ->assertSessionHasErrors(['code' => __('keyring::keyring.invalid')]);
        $this->assertGuest();
    });

    it('ends with its code', function (string $end) {
        [$link, $code] = sentLink($this->user);

        match ($end) {
            'expired' => $this->travel(11)->minutes(),
            'replaced' => $this->post(route('keyring.login.send', 'email-code')),
            'out of guesses' => collect(range(1, 5))->each(fn () => $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000'])),
        };

        $this->getJson($link)->assertJsonPath('props.code', null)->assertJsonPath('props.sameBrowser', false);
        $this->post('/login/challenge/email-code/link', ['code' => $code])->assertSessionHasErrors();
        $this->assertGuest();
    })->with(['expired', 'replaced', 'out of guesses']);

    it('ends with the sign in, though its code has time left', function () {
        $this->travel(5)->minutes();
        Notification::fake();
        $this->post(route('keyring.login.send', 'email-code'));
        [$link] = sentLink($this->user);

        $this->getJson($link)->assertJsonPath('props.expiresAt', now()->addMinutes(5)->toAtomString());

        $this->travel(5)->minutes();
        $this->travel(1)->second();

        $this->getJson($link)->assertJsonPath('props.code', null)->assertJsonPath('props.expiresAt', null);
    });

    it('counts a wrong code sent with its button against the same guesses as a typed one', function () {
        [, $code] = sentLink($this->user);

        foreach (range(1, 4) as $guess) {
            $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);
        }

        $this->post('/login/challenge/email-code/link', ['code' => '00000000'])
            ->assertSessionHasErrors(['code' => __('keyring::keyring.too_many_codes')]);
        $this->post('/login/challenge/email-code/link', ['code' => $code])
            ->assertSessionHasErrors(['code' => __('keyring::keyring.too_many_codes')]);
        $this->assertGuest();
    });

    it('is held to the account\'s rate limits like a typed code', function () {
        config(['keyring.limits.per_account' => 2]);
        [, $code] = sentLink($this->user);

        foreach (range(1, 2) as $guess) {
            $this->post(route('keyring.login.verify', 'email-code'), ['code' => '00000000']);
        }

        $this->post('/login/challenge/email-code/link', ['code' => $code])->assertSessionHasErrors('code');
        $this->assertGuest();

        $this->travel(61)->seconds();
        $this->post('/login/challenge/email-code/link', ['code' => $code])->assertRedirect('/dashboard');
    });

    it('opens its page sixty times a minute from one address', function () {
        [$link] = sentLink($this->user);

        foreach (range(1, 60) as $open) {
            $this->getJson($link)->assertOk();
        }

        $this->getJson($link)->assertTooManyRequests();
    });

    it('answers a frontend Laravel doesn\'t serve with the page\'s props, and the sign in', function () {
        [$link, $code] = sentLink($this->user);

        elsewhere(fn () => $this->getJson($link)->assertExactJson([
            'page' => 'sign-in-link',
            'props' => ['code' => null, 'sameBrowser' => false, 'url' => null, 'expiresAt' => now()->addMinutes(10)->toAtomString()],
        ]));

        $this->getJson($link)->assertOk()
            ->assertJsonPath('page', 'sign-in-link')
            ->assertJsonPath('props.sameBrowser', true)
            ->assertJsonPath('props.url', '/login/challenge/email-code/link');

        $this->postJson('/login/challenge/email-code/link', ['code' => '00000000'])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['code' => __('keyring::keyring.invalid')]);

        $this->postJson('/login/challenge/email-code/link', ['code' => $code])
            ->assertOk()
            ->assertJsonPath('status', 'authenticated')
            ->assertJsonPath('redirect', url('/dashboard'));
    });

    it('answers a frontend with nothing to show once the link has ended', function () {
        [$link] = sentLink($this->user);
        $this->post(route('keyring.login.send', 'email-code'));

        $this->getJson($link)->assertExactJson([
            'page' => 'sign-in-link',
            'props' => ['code' => null, 'sameBrowser' => false, 'url' => null, 'expiresAt' => null],
        ]);
    });

    it('logs a link Keyring didn\'t make, and shows no code', function (string $token) {
        $this->getJson(route('keyring.login.link', ['token' => $token]))
            ->assertOk()
            ->assertJsonPath('props.code', null)
            ->assertJsonPath('props.sameBrowser', false);

        expect(logEntry('link_refused')->meta)->toBe(['link' => 'sign_in_link', 'reason' => 'token']);
    })->with([
        'garbled' => 'not-a-link',
        'something else Keyring encrypted' => fn () => Crypt::encryptString(json_encode(['attempt', 'code'])),
        'a link missing its parts' => fn () => Crypt::encryptString(json_encode(['keyring-sign-in-link', 'attempt'])),
    ]);

    it('still sends an app\'s own code email that takes no link', function () {
        $own = new class('', 0) extends Illuminate\Notifications\Notification
        {
            public function __construct(public string $code, public int $minutes) {}

            /** @return list<string> */
            public function via(object $notifiable): array
            {
                return ['mail'];
            }
        };
        Keyring::notifications(['verification_code' => $own::class]);

        $this->post(route('keyring.login.send', 'email-code'))->assertSessionHasNoErrors();

        $code = Notification::sent($this->user, $own::class)->sole()->code;
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => $code])->assertRedirect('/dashboard');
    });

    it('is sent with the headers of a page an emailed link opens', function () {
        [$link, $code] = sentLink($this->user);

        $this->inertia()->get($link)->assertJsonPath('component', 'auth/sign-in-link')
            ->assertHeader('Referrer-Policy', 'no-referrer')->assertHeader('X-Frame-Options', 'DENY');

        // An Inertia app keeps the page's policy, so it loads the next in full.
        $this->post('/login/challenge/email-code/link', ['code' => $code])
            ->assertStatus(409)
            ->assertHeader('X-Inertia-Location', url('/dashboard'));
    });

    it('isn\'t sent for a step-up or to add the address', function () {
        $this->post(route('keyring.login.verify', 'email-code'), ['code' => sentLink($this->user)[1]]);
        $this->freshAt(now()->subHour());
        Notification::fake();

        $this->post(route('keyring.authenticators.store', 'totp'))->assertRedirect(route('keyring.confirm.challenge'));
        $this->post(route('keyring.confirm.send', 'email-code'))->assertSessionHas('status', 'code-sent');

        Authenticator::query()->where('factor', 'email-code')->delete();
        $this->freshAt(now())->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();

        expect(Notification::sent($this->user, VerificationCode::class)->pluck('url')->all())->toBe([null, null]);
    });
});

/**
 * A step an app asks for that is no authenticator, as a custom factor says it.
 */
class MagicWord extends Factor
{
    public function key(): string
    {
        return 'magic-word';
    }

    public function categories(Authenticator $authenticator): array
    {
        return [Category::Address];
    }

    public function verify(Attempt $attempt, Authenticator $authenticator, Request $request): ?Verification
    {
        return hash_equals((string) $authenticator->secret, (string) $request->input('code')) ? $this->verified($authenticator) : null;
    }
}
