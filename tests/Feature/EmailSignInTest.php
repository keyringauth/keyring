<?php

declare(strict_types=1);

use Illuminate\Auth\Events\Verified;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Validator;
use Illuminate\Testing\TestResponse;
use Keyring\Contracts\CreatesNewUsers;
use Keyring\Enums\Assurance;
use Keyring\Exceptions\EmailSignInRequired;
use Keyring\Facades\Keyring;
use Keyring\Factors\EmailCode;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Login\EmailSignIns;
use Keyring\Models\Authenticator;
use Keyring\Notifications\AlreadyRegistered;
use Keyring\Notifications\VerificationCode;
use Keyring\Sessions\SessionAssurance;
use Keyring\Support\EncryptedSession;
use Keyring\Tests\Fixtures\User;

beforeEach(function () {
    Notification::fake();
    Keyring::factors([WebAuthn::passkeys(), Totp::class, RecoveryCodes::class, EmailCode::asSignIn()]);

    $this->user = taylor(['password' => null]);
});

/**
 * The newest code emailed to the user, and the link beside it if there was one.
 *
 * @return array{code: string, url: ?string}
 */
function emailedSignIn(User $user): array
{
    $sent = null;

    Notification::assertSentTo($user, VerificationCode::class, function (VerificationCode $notification) use (&$sent) {
        $sent = ['code' => $notification->code, 'url' => $notification->url];

        return true;
    });

    return $sent;
}

function askForCode(string $email = 'taylor@example.com'): TestResponse
{
    return test()->postJson(route('keyring.login.email.send'), ['email' => $email]);
}

/**
 * An action that registers with a name and an address alone.
 */
class CreateUserWithoutPassword implements CreatesNewUsers
{
    public function validate(array $input): array
    {
        return Validator::make($input, ['name' => ['required', 'string'], 'email' => ['required', 'string', 'email']])->validate();
    }

    public function create(array $input): User
    {
        return User::create(['name' => $input['name'], 'email' => strtolower($input['email']), 'password' => null]);
    }
}

describe('signing in with an emailed code', function () {
    it('sends a code to the address, which signs in at AAL1 as a knowledge factor', function () {
        askForCode()->assertOk()->assertExactJson(['status' => 'code-sent', 'message' => 'We sent you a new code.']);

        Notification::assertSentTo($this->user, VerificationCode::class, fn (VerificationCode $notification) => $notification->signingIn
            && str_contains(renderedMail($notification->toMail($this->user))['text'], 'Nobody can sign in without this code.'));

        $this->postJson(route('keyring.login.email'), ['code' => emailedSignIn($this->user)['code']])
            ->assertOk()
            ->assertJsonPath('status', 'authenticated');

        $this->assertAuthenticatedAs($this->user);
        expect(app(SessionAssurance::class)->level())->toBe(Assurance::AAL1)
            ->and(logEntry('signed_in')->meta['factors'])->toBe(['email-code'])
            ->and(app(EmailSignIns::class)->current())->toBeNull();
    });

    it('answers an address with no account the same, and sends nothing', function () {
        askForCode('nobody@example.com')->assertOk()->assertExactJson(['status' => 'code-sent', 'message' => 'We sent you a new code.']);

        Notification::assertNothingSent();
        expect(app(EmailSignIns::class)->current())->toMatchArray(['user' => null, 'address' => 'nobody@example.com']);
    });

    it('sends a page visit back to the login page with the status', function () {
        $this->post(route('keyring.login.email.send'), ['email' => 'taylor@example.com'])->assertSessionHas('status', 'code-sent');
    });

    it('says on the login page that a code was sent, and how long it is', function () {
        $this->getJson('/login')->assertJsonPath('props.emailSignIn', ['length' => 8, 'sent' => false, 'expiresAt' => null])
            ->assertJsonPath('props.canSignInWithPassword', false)
            ->assertJsonPath('props.canResetPassword', false);

        askForCode('nobody@example.com');

        $this->getJson('/login')->assertJsonPath('props.emailSignIn.sent', true)
            ->assertJsonPath('props.emailSignIn.expiresAt', now()->addMinutes(10)->toAtomString());
    });

    it('refuses a wrong code, and one for an address with no account, the same way', function (string $email) {
        askForCode($email);

        $this->postJson(route('keyring.login.email'), ['code' => '00000000'])
            ->assertUnprocessable()
            ->assertExactJson(['message' => __('auth.failed'), 'errors' => ['code' => [__('auth.failed')]], 'reason' => 'invalid_credentials']);
    })->with(['an account' => 'taylor@example.com', 'no account' => 'nobody@example.com']);

    it('ends after five wrong guesses, with an account or without', function (string $email) {
        askForCode($email);

        foreach (range(1, 5) as $guess) {
            $this->postJson(route('keyring.login.email'), ['code' => '0000000'.$guess])->assertUnprocessable();
        }

        $this->postJson(route('keyring.login.email'), ['code' => '00000000'])
            ->assertUnprocessable()
            ->assertJsonPath('reason', 'too_many_codes')
            ->assertJsonPath('page', 'login')
            ->assertJsonValidationErrors('email');

        $this->postJson(route('keyring.login.email'), ['code' => '00000000'])->assertJsonPath('reason', 'expired');
    })->with(['an account' => 'taylor@example.com', 'no account' => 'nobody@example.com']);

    it('sends a page visit with nothing to type a code for back to the login page', function () {
        $this->post(route('keyring.login.email'), ['code' => '12345678'])
            ->assertRedirect(route('login'))
            ->assertSessionHasErrors('email');
    });

    it('keeps the guesses when the same address asks again, and starts over for another', function () {
        askForCode();
        $first = app(EmailSignIns::class)->current()['id'];
        askForCode('TAYLOR@example.com ');

        expect(app(EmailSignIns::class)->current()['id'])->toBe($first);

        askForCode('nobody@example.com');

        expect(app(EmailSignIns::class)->current()['id'])->not->toBe($first);
    });

    it('sends three codes to an address in ten minutes, with an account or without', function (string $email) {
        foreach (range(1, 3) as $ask) {
            askForCode($email)->assertOk();
        }

        askForCode($email)->assertTooManyRequests()->assertJsonValidationErrors('email')->assertJsonPath('reason', 'throttled');
    })->with(['an account' => 'taylor@example.com', 'no account' => 'nobody@example.com']);

    it('sends nothing to someone the app keeps out', function () {
        Keyring::allowSignInWhen(fn () => false);

        askForCode()->assertOk();

        Notification::assertNothingSent();
    });

    it('refuses the code once the address changed since it was sent', function () {
        askForCode();
        $code = emailedSignIn($this->user)['code'];
        $this->user->forceFill(['email' => 'moved@example.com'])->saveQuietly();

        $this->postJson(route('keyring.login.email'), ['code' => $code])->assertUnprocessable();
        $this->assertGuest();
    });

    it('forgets the sign-in when another kind starts, and drops one from another guard', function () {
        askForCode();

        Keyring::fake();
        $this->postJson('/login/passkey', ['credential' => '{}']);

        expect(app(EmailSignIns::class)->current())->toBeNull();

        app(EncryptedSession::class)->put(EmailSignIns::KEY, ['id' => 'x', 'address' => 'a', 'expires_at' => now()->addHour()->getTimestamp(), 'code_expires_at' => 0, 'guard' => 'other']);

        expect(app(EmailSignIns::class)->current())->toBeNull()
            ->and(app(EncryptedSession::class)->get(EmailSignIns::KEY))->toBeNull();
    });

    it('still asks for a second factor the policy wants', function () {
        Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create(['created_at' => now()->subMonth()]);

        askForCode();

        $this->postJson(route('keyring.login.email'), ['code' => emailedSignIn($this->user)['code']])
            ->assertStatus(202)
            ->assertJsonPath('page', 'challenge');
    });

    it('lets in an unverified account with no password, and verifies it', function () {
        Event::fake([Verified::class]);
        $this->user->forceFill(['email_verified_at' => null])->saveQuietly();

        askForCode();
        $this->postJson(route('keyring.login.email'), ['code' => emailedSignIn($this->user)['code']])->assertOk();

        expect($this->user->fresh()->hasVerifiedEmail())->toBeTrue();
        Event::assertDispatched(Verified::class);
    });

    it('keeps out an unverified account with a password', function () {
        Keyring::factors([Password::class, EmailCode::asSignIn()]);
        DB::table('users')->where('id', $this->user->id)->update(['email_verified_at' => null, 'password' => Hash::make('password')]);

        askForCode()->assertOk();

        Notification::assertNothingSent();
    });

    it('finishes from the link\'s button, in the browser that asked', function () {
        Keyring::factors([EmailCode::asSignIn()->withLink()]);
        askForCode();
        ['code' => $code, 'url' => $url] = emailedSignIn($this->user);

        $this->getJson($url)->assertOk()->assertJsonPath('props.sameBrowser', true)->assertJsonPath('props.code', $code);

        $this->postJson(route('keyring.login.link.store'), ['code' => $code])->assertOk()->assertJsonPath('status', 'authenticated');
    });

    it('is a step-up the user can confirm with', function () {
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());

        $this->getJson(route('keyring.confirm.challenge'))
            ->assertJsonPath('props.factor', 'email-code')
            ->assertJsonPath('props.authenticator.id', null);

        $this->postJson(route('keyring.confirm.send', 'email-code'))->assertOk();
        $this->postJson(route('keyring.confirm.verify', 'email-code'), ['code' => emailedSignIn($this->user)['code']])->assertOk();
    });

    it('can\'t be added or removed: every user has it', function () {
        // One begun while codes were a step after the password.
        Keyring::factors([Password::class, EmailCode::asExtraStep()]);
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
        $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();
        Keyring::factors([EmailCode::asSignIn()]);

        $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertNotFound();
        $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => emailedSignIn($this->user)['code']])->assertNotFound();

        expect($this->user->keyring->of(EmailCode::KEY))->toHaveCount(1)
            ->and($this->user->keyring->canSignIn())->toBeTrue()
            ->and($this->user->keyring->hasSecondFactor())->toBeFalse();
    });

    it('is a 404 unless codes sign in', function () {
        Keyring::factors([Password::class, EmailCode::asExtraStep()]);

        askForCode()->assertNotFound();
        $this->postJson(route('keyring.login.email'), ['code' => '12345678'])->assertNotFound();
        $this->getJson('/login')->assertJsonPath('props.emailSignIn', null);
    });

    it('keeps its sealed link to the sign in it was sent for', function () {
        $factor = EmailCode::asSignIn()->withLink();

        expect($factor->openLink(Crypt::encryptString(json_encode(['keyring-sign-in-link', 'nope', '12345678', now()->addHour()->getTimestamp()]))))
            ->toMatchArray(['attempt' => 'nope', 'code' => null]);
    });
});

describe('an app without passwords', function () {
    it('answers the password routes with a 404', function () {
        $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertNotFound();
        $this->getJson('/forgot-password')->assertNotFound();
        $this->postJson('/forgot-password', ['email' => 'taylor@example.com'])->assertNotFound();
        $this->getJson('/reset-password/token')->assertNotFound();
        $this->postJson('/reset-password', [])->assertNotFound();
    });

    it('registers without a password, and the new account signs in by email', function () {
        Keyring::createUsersUsing(CreateUserWithoutPassword::class);

        $this->postJson(route('register.store'), ['name' => 'Ada', 'email' => 'ada@example.com'])->assertOk()->assertJsonPath('status', 'registration-received');

        $ada = User::query()->where('email', 'ada@example.com')->firstOrFail();

        expect($ada->password)->toBeNull()->and($ada->hasVerifiedEmail())->toBeFalse();

        askForCode('ada@example.com');
        $this->postJson(route('keyring.login.email'), ['code' => emailedSignIn($ada)['code']])->assertOk();

        expect($ada->fresh()->hasVerifiedEmail())->toBeTrue();
    });

    it('answers a taken address the same, without a reset link', function () {
        Keyring::createUsersUsing(CreateUserWithoutPassword::class);

        $this->postJson(route('register.store'), ['name' => 'Taylor', 'email' => 'taylor@example.com'])->assertOk()->assertJsonPath('status', 'registration-received');

        Notification::assertSentOnDemand(AlreadyRegistered::class, fn ($notification) => $notification->resetUrl === null);
    });

    it('won\'t register anyone while codes don\'t sign in either', function () {
        Keyring::factors([WebAuthn::passkeys()]);
        Keyring::createUsersUsing(CreateUserWithoutPassword::class);

        $this->withoutExceptionHandling();

        expect(fn () => $this->postJson(route('register.store'), ['name' => 'Ada', 'email' => 'ada@example.com']))->toThrow(EmailSignInRequired::class);
        expect(User::query()->where('email', 'ada@example.com')->exists())->toBeFalse();
    });
});
