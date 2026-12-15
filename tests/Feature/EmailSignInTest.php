<?php

declare(strict_types=1);

use Illuminate\Auth\Events\Verified;
use Illuminate\Cache\RateLimiter;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Str;
use Illuminate\Support\Timebox;
use Illuminate\Testing\TestResponse;
use Keyring\Contracts\CreatesNewUsers;
use Keyring\Contracts\SessionRegistry;
use Keyring\Enums\Assurance;
use Keyring\Enums\Category;
use Keyring\Exceptions\EmailSignInRequired;
use Keyring\Facades\Keyring;
use Keyring\Factors\EmailCode;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Login\EmailSignIns;
use Keyring\Login\Requirement;
use Keyring\Login\Verification;
use Keyring\Models\Authenticator;
use Keyring\Models\PendingChange;
use Keyring\Notifications\AlreadyRegistered;
use Keyring\Notifications\VerificationCode;
use Keyring\Sessions\RegisteredSession;
use Keyring\Sessions\SessionAssurance;
use Keyring\Support\EncryptedSession;
use Keyring\Support\Throttle;
use Keyring\Tests\Fixtures\SoftDeletingUser;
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

function emailSignInOtherSession(User $user): string
{
    $now = now()->getTimestamp();

    app(SessionRegistry::class)->save(new RegisteredSession(
        id: $id = Str::random(40),
        userId: (string) $user->getKey(),
        userType: RegisteredSession::typeOf($user),
        guard: 'web',
        deviceId: null,
        assurance: Assurance::AAL1,
        ip: '198.51.100.1',
        userAgent: 'Other device',
        authenticatedAt: $now,
        lastActivityAt: $now,
        expiresAt: $now + 86400,
    ));

    return $id;
}

/**
 * Sign in by email from this browser, sign out, and return the device
 * cookie it was given, once the codes it took are counted out.
 */
function emailSignInDevice(): string
{
    askForCode()->assertOk();
    $device = test()->postJson(route('keyring.login.email'), ['code' => emailedSignIn(test()->user)['code']])
        ->assertOk()
        ->getCookie('known_device')
        ->getValue();
    test()->post('/logout');
    test()->flushSession();
    test()->travel(11)->minutes();

    return $device;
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
    it('sends a code to the address, which signs in at AAL1 without being a factor', function () {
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
        $pending = app(EmailSignIns::class)->current();

        expect($pending['address'])->toBe('nobody@example.com')
            ->and(app(EmailSignIns::class)->user($pending))->toBeNull();
    });

    it('sends a page visit back to the login page with the status', function () {
        $this->post(route('keyring.login.email.send'), ['email' => 'taylor@example.com'])->assertSessionHas('status', 'code-sent');
    });

    it('says on the login page that a code was sent, and how long it is', function () {
        $this->getJson('/login')->assertJsonPath('props.emailSignIn', ['length' => 8, 'sent' => false, 'expiresAt' => null])
            ->assertJsonPath('props.canSignInWithPassword', false)
            ->assertJsonPath('props.canResetPassword', false);

        // Frozen, so the code expires ten minutes from the second it was sent.
        $this->freezeSecond();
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

    it('starts a new sign-in when asked again after the last wrong guess, and its code signs in', function () {
        askForCode();
        $first = app(EmailSignIns::class)->current()['id'];

        foreach (range(1, 5) as $guess) {
            $this->postJson(route('keyring.login.email'), ['code' => '0000000'.$guess])->assertUnprocessable()->assertJsonPath('reason', 'invalid_credentials');
        }

        Notification::fake();
        askForCode()->assertOk();

        expect(app(EmailSignIns::class)->current()['id'])->not->toBe($first);

        $this->postJson(route('keyring.login.email'), ['code' => emailedSignIn($this->user)['code']])
            ->assertOk()
            ->assertJsonPath('status', 'authenticated');
    });

    it('starts a new sign-in for an address with no account the same way', function () {
        askForCode('nobody@example.com');
        $first = app(EmailSignIns::class)->current()['id'];

        foreach (range(1, 5) as $guess) {
            $this->postJson(route('keyring.login.email'), ['code' => '0000000'.$guess])->assertUnprocessable();
        }

        askForCode('nobody@example.com')->assertOk();

        expect(app(EmailSignIns::class)->current()['id'])->not->toBe($first);
        $this->postJson(route('keyring.login.email'), ['code' => '00000000'])->assertJsonPath('reason', 'invalid_credentials');
    });

    it('checks the code for shape first, and never counts a missing one as a guess', function () {
        $this->postJson(route('keyring.login.email'), [])->assertUnprocessable()->assertExactJson([
            'message' => 'The code field is required.',
            'errors' => ['code' => ['The code field is required.']],
        ]);

        askForCode();

        foreach (range(1, 5) as $guess) {
            $this->postJson(route('keyring.login.email'), ['code' => '0000000'.$guess])->assertJsonPath('reason', 'invalid_credentials');
            $this->postJson(route('keyring.login.email'), ['code' => ''])->assertJsonValidationErrors('code');
        }

        $this->postJson(route('keyring.login.email'), ['code' => str_repeat('1', 33)])->assertJsonValidationErrors('code');
        $this->postJson(route('keyring.login.email'), ['code' => '00000000'])->assertJsonPath('reason', 'too_many_codes');
    });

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

    it('takes six asks a minute from one IP address, whichever addresses they name, then refuses the same way with an account or without', function () {
        $other = taylor(['name' => 'Other', 'email' => 'other@example.com', 'password' => null]);

        foreach (['taylor@example.com', 'one@example.com', 'two@example.com', 'three@example.com', 'four@example.com', 'five@example.com'] as $email) {
            askForCode($email)->assertOk();
        }

        $known = askForCode('other@example.com')->assertTooManyRequests()->assertJsonPath('reason', 'throttled');
        $unknown = askForCode('nobody@example.com')->assertTooManyRequests();

        expect($unknown->json())->toBe($known->json());
        Notification::assertNotSentTo($other, VerificationCode::class);
        Notification::assertSentToTimes($this->user, VerificationCode::class, 1);
    });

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

    // A confirmed email change that lands after the code's account was
    // looked up, and before the code signs in: the code went to the old
    // address, so whoever holds it doesn't sign in as the new one.
    it('refuses the code, counting the guess, when the address changes after the account was looked up', function (bool $verified, string $route) {
        Event::fake([Verified::class]);
        Keyring::factors([EmailCode::asSignIn()->withLink()]);
        $this->user->forceFill(['email_verified_at' => $verified ? now() : null])->saveQuietly();
        $other = emailSignInOtherSession($this->user);
        askForCode();
        $pending = app(EmailSignIns::class)->current()['id'];
        ['code' => $code, 'url' => $url] = emailedSignIn($this->user);
        $this->getJson($url)->assertJsonPath('props.code', $code);

        Keyring::allowSignInWhen(function (User $user) {
            DB::table('users')->where('id', $user->id)->update(['email' => 'theirs@example.com', 'email_verified_at' => now()]);

            return true;
        });

        $this->postJson(route($route), ['code' => $code])->assertUnprocessable()->assertJsonPath('reason', 'invalid_credentials');

        $this->assertGuest();
        expect(app(SessionRegistry::class)->forUser($this->user)->pluck('id')->all())->toBe([$other])
            ->and(app(SessionRegistry::class)->find($other)->revokedAt)->toBeNull()
            ->and($this->user->fresh()->email)->toBe('theirs@example.com')
            ->and(Keyring::factor('email-code')->guessesFor($pending))->toBe(1);
        Event::assertNotDispatched(Verified::class);

        // Carrying on as after a wrong code, so nothing says this one was right.
        $this->postJson(route('keyring.login.email'), ['code' => $code])->assertJsonPath('reason', 'invalid_credentials');
        expect(Keyring::factor('email-code')->guessesFor($pending))->toBe(2);
    })->with([
        'verified, typed' => [true, 'keyring.login.email'],
        'verified, from the link' => [true, 'keyring.login.link.store'],
        'unverified, typed' => [false, 'keyring.login.email'],
        'unverified, from the link' => [false, 'keyring.login.link.store'],
    ]);

    // The check uses the credentials the sign-in kept when the code was
    // sent, so a gate that reloads the user can't make the new address
    // look like the one the code went to.
    it('refuses the code when the address changes and the gate reloads the user', function () {
        askForCode();
        $code = emailedSignIn($this->user)['code'];

        Keyring::allowSignInWhen(function (User $user) {
            DB::table('users')->where('id', $user->id)->update(['email' => 'theirs@example.com']);
            $user->refresh();

            return true;
        });

        $this->postJson(route('keyring.login.email'), ['code' => $code])->assertUnprocessable()->assertJsonPath('reason', 'invalid_credentials');

        $this->assertGuest();
        expect(app(SessionRegistry::class)->forUser($this->user))->toBeEmpty();
    });

    it('leaves an email change waiting alone when the address moved before the code was typed', function () {
        $this->user->forceFill(['email_verified_at' => null])->saveQuietly();
        askForCode();
        $code = emailedSignIn($this->user)['code'];
        $change = tap(new PendingChange([
            'attribute' => 'email',
            'value' => 'next@example.com',
            'previous_value' => 'moved@example.com',
            'confirm_token' => PendingChange::hashToken('confirm'),
            'revert_token' => PendingChange::hashToken('revert'),
            'expires_at' => now()->addDay(),
        ]), fn (PendingChange $change) => $change->authenticatable()->associate($this->user)->save());

        Keyring::allowSignInWhen(function (User $user) {
            DB::table('users')->where('id', $user->id)->update(['email' => 'moved@example.com']);

            return true;
        });

        $this->postJson(route('keyring.login.email'), ['code' => $code])->assertUnprocessable();

        $this->assertGuest();
        expect($change->fresh()->isPending())->toBeTrue()
            ->and($this->user->fresh()->hasVerifiedEmail())->toBeFalse();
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

    it('still asks for a second factor the policy wants, which alone is all that counts', function () {
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create(['created_at' => now()->subMonth()]);

        askForCode();

        $this->postJson(route('keyring.login.email'), ['code' => emailedSignIn($this->user)['code']])
            ->assertStatus(202)
            ->assertJsonPath('page', 'challenge');

        $this->postJson(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertOk();

        expect(app(SessionAssurance::class)->level())->toBe(Assurance::AAL1);
    });

    it('never takes the code alone in place of a second factor the user has, under any policy asked for if enrolled', function (Requirement $policy) {
        Keyring::require($policy);
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create(['created_at' => now()->subMonth()]);

        askForCode();

        $this->postJson(route('keyring.login.email'), ['code' => emailedSignIn($this->user)['code']])
            ->assertStatus(202)
            ->assertJsonPath('page', 'challenge');
        $this->assertGuest();

        $this->postJson(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertOk();

        $this->assertAuthenticatedAs($this->user);
        expect(app(SessionAssurance::class)->level())->toBe(Assurance::AAL1);
    })->with([
        'factors(2)' => fn () => Requirement::factors(2)->ifEnrolled(),
        'steps(2)' => fn () => Requirement::steps(2)->ifEnrolled(),
        'aal2' => fn () => Requirement::aal2()->ifEnrolled(),
    ]);

    it('plans the code in place of a password only, never another factor', function () {
        $email = new Verification(EmailCode::KEY, null, [Category::Address], at: now()->getTimestamp(), signsIn: true);
        $password = new Verification('password', 'p', [Category::Knowledge], at: now()->getTimestamp());
        $totp = new Verification('totp', 'a', [Category::Possession], at: now()->getTimestamp());
        $limited = Requirement::factors(2)->ifEnrolled()->limitedTo([$email, $totp]);

        expect($limited->toArray())->toMatchArray(['factors' => 1, 'steps' => 0, 'categories' => ['possession']])
            ->and($limited->isMetBy([$email]))->toBeFalse()
            ->and($limited->isMetBy([$email, $totp]))->toBeTrue()
            ->and(Requirement::steps(2)->ifEnrolled()->limitedTo([$email, $totp])->isMetBy([$email]))->toBeFalse()
            ->and(Requirement::factors(2)->ifEnrolled()->limitedTo([$email, $password])->isMetBy([$email]))->toBeTrue()
            ->and(Requirement::factors(2)->ifEnrolled()->limitedTo([$email])->isMetBy([$email]))->toBeTrue()
            ->and(Requirement::factors(2)->ifEnrolled()->limitedTo([$totp])->toArray()['categories'])->toBe([]);
    });

    it('never counts the code as a step beside the factors a user has, for any number of steps asked for if enrolled', function () {
        Keyring::factors([Password::class, Totp::class, EmailCode::asSignIn()]);
        $this->user->forceFill(['password' => Hash::make('password')])->saveQuietly();
        $email = new Verification(EmailCode::KEY, null, [Category::Address], at: now()->getTimestamp(), signsIn: true);
        $password = new Verification('password', null, [Category::Knowledge], at: now()->getTimestamp());

        // A password alone: the code stands in for it, and is never asked
        // for beside it.
        foreach ([2, 3] as $steps) {
            $reachable = $this->user->keyring->refresh()->reachable(Requirement::steps($steps)->ifEnrolled());

            expect($reachable->isMetBy([$password]))->toBeTrue()
                ->and($reachable->isMetBy([$email]))->toBeTrue();
        }

        // A password and an app: both, and not the code on top.
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create(['created_at' => now()->subMonth()]);
        $app = new Verification('totp', $totp->id, [Category::Possession], at: now()->getTimestamp());
        $reachable = $this->user->keyring->refresh()->reachable(Requirement::steps(3)->ifEnrolled());

        expect($reachable->isMetBy([$password, $app]))->toBeTrue()
            ->and($reachable->isMetBy([$password]))->toBeFalse()
            ->and($reachable->isMetBy([$email, $app]))->toBeFalse();
    });

    it('meets a requirement for one factor of any kind alone, and adds nothing beside a factor', function () {
        $email = new Verification(EmailCode::KEY, null, [Category::Address], at: now()->getTimestamp(), signsIn: true);
        $step = new Verification(EmailCode::KEY, null, [Category::Address], at: now()->getTimestamp());
        $totp = new Verification('totp', 'a', [Category::Possession], at: now()->getTimestamp());

        expect(Requirement::aal1()->isMetBy([$email]))->toBeTrue()
            ->and(Requirement::aal1()->isMetBy([$step]))->toBeFalse()
            ->and(Requirement::aal1()->including(Category::Knowledge)->isMetBy([$email]))->toBeFalse()
            ->and(Requirement::aal2()->isMetBy([$email, $totp]))->toBeFalse()
            ->and(Requirement::factors(2)->isMetBy([$email, $totp]))->toBeFalse()
            ->and(Assurance::of([$email]))->toBe(Assurance::AAL1)
            ->and(Assurance::of([$email, $totp]))->toBe(Assurance::AAL1)
            ->and(Assurance::of([$email, new Verification('webauthn', 'k', [Category::Possession, Category::Inherence], true, now()->getTimestamp())]))->toBe(Assurance::AAL2)
            ->and(Requirement::aal1()->wouldProgress([], $email))->toBeTrue()
            ->and(Requirement::aal1()->wouldProgress([$totp], $email))->toBeFalse()
            ->and(Requirement::aal2()->ifEnrolled()->limitedTo([$email, $totp])->toArray())->toMatchArray(['factors' => 1, 'steps' => 0, 'categories' => ['possession']])
            ->and(Verification::fromArray($email->toArray())->signsIn)->toBeTrue()
            ->and(unserialize(serialize($email))->signsIn)->toBeTrue()
            ->and($step->toArray())->not->toHaveKey('signs_in');
    });

    it('lets a user with a password sign in with it, or the code, alone', function () {
        DB::table('users')->where('id', $this->user->id)->update(['password' => Hash::make('password')]);
        Keyring::factors([Password::class, EmailCode::asSignIn()]);

        $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk();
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

    it('keeps out an unverified account with a password even where registration says when an address is taken', function () {
        revealTakenAddresses();
        DB::table('users')->where('id', $this->user->id)->update(['email_verified_at' => null, 'password' => Hash::make('password')]);

        askForCode()->assertOk();

        Notification::assertNothingSent();
    });

    it('keeps out an unverified account with a password the app no longer lets it have', function () {
        Keyring::factors([Password::class, EmailCode::asSignIn()]);
        Keyring::allowPasswordsWhen(fn () => false);
        DB::table('users')->where('id', $this->user->id)->update(['email_verified_at' => null, 'password' => Hash::make('password')]);

        askForCode()->assertOk();

        Notification::assertNothingSent();
    });

    it('keeps out an unverified account with any other way in stored, and leaves it unverified', function (string $stored) {
        $this->user->forceFill(['email_verified_at' => null])->saveQuietly();

        // Stored after the code was sent: refused when it's typed too.
        askForCode()->assertOk();
        $code = emailedSignIn($this->user)['code'];
        Authenticator::factory()->{$stored}()->for($this->user, 'authenticatable')->create();

        $this->postJson(route('keyring.login.email'), ['code' => $code])->assertUnprocessable()->assertJsonPath('reason', 'invalid_credentials');
        $this->assertGuest();

        // And sent nothing once it's there.
        app(EmailSignIns::class)->forget();
        Notification::fake();
        askForCode()->assertOk();

        Notification::assertNothingSent();
        expect($this->user->fresh()->hasVerifiedEmail())->toBeFalse();
    })->with([
        'a linked identity provider' => 'sso',
        'a passkey' => 'passkey',
        'an authenticator app' => 'totp',
    ]);

    it('refuses the code, and leaves the account unverified, when a way in is stored after the account was looked up', function () {
        $this->user->forceFill(['email_verified_at' => null])->saveQuietly();
        askForCode();
        $pending = app(EmailSignIns::class)->current()['id'];
        $code = emailedSignIn($this->user)['code'];

        // Whoever registered the address saves a passkey from their own
        // session after the code's account passed the check, and before
        // the code verifies the address.
        Keyring::allowSignInWhen(function (User $user) {
            if (! Authenticator::query()->where('authenticatable_id', $user->id)->exists()) {
                Authenticator::factory()->passkey()->for($user, 'authenticatable')->create();
            }

            return true;
        });

        $this->postJson(route('keyring.login.email'), ['code' => $code])->assertUnprocessable()->assertJsonPath('reason', 'invalid_credentials');

        $this->assertGuest();
        expect($this->user->fresh()->hasVerifiedEmail())->toBeFalse()
            ->and(Keyring::factor('email-code')->guessesFor($pending))->toBe(1);

        // The sign-in carries on, as after a wrong code.
        $this->postJson(route('keyring.login.email'), ['code' => $code])->assertJsonPath('reason', 'invalid_credentials');
    });

    it('signs in, without verifying again, an account whose address was verified after it was looked up', function () {
        Event::fake([Verified::class]);
        $this->user->forceFill(['email_verified_at' => null])->saveQuietly();
        askForCode();
        $code = emailedSignIn($this->user)['code'];
        $other = emailSignInOtherSession($this->user);

        Keyring::allowSignInWhen(function (User $user) {
            DB::table('users')->where('id', $user->id)->update(['email_verified_at' => now()]);

            return true;
        });

        $this->postJson(route('keyring.login.email'), ['code' => $code])->assertOk();

        $this->assertAuthenticatedAs($this->user);
        expect(app(SessionRegistry::class)->find($other)->revokedAt)->toBeNull();
        Event::assertNotDispatched(Verified::class);
    });

    it('refuses the code for an account deleted after it was looked up', function () {
        $this->user->forceFill(['email_verified_at' => null])->saveQuietly();
        askForCode();
        $code = emailedSignIn($this->user)['code'];

        Keyring::allowSignInWhen(function (User $user) {
            DB::table('users')->where('id', $user->id)->delete();

            return true;
        });

        $this->postJson(route('keyring.login.email'), ['code' => $code])->assertUnprocessable()->assertJsonPath('reason', 'invalid_credentials');

        $this->assertGuest();
    });

    it('refuses the code, and leaves the account unverified, for an account soft deleted after it was looked up', function () {
        Schema::table('users', fn (Blueprint $table) => $table->softDeletes());
        config(['auth.providers.users.model' => SoftDeletingUser::class]);
        $user = SoftDeletingUser::query()->findOrFail($this->user->id);
        $user->forceFill(['email_verified_at' => null])->saveQuietly();
        askForCode();
        $code = emailedSignIn($user)['code'];

        Keyring::allowSignInWhen(function (SoftDeletingUser $user) {
            DB::table('users')->where('id', $user->id)->update(['deleted_at' => now()]);

            return true;
        });

        $this->postJson(route('keyring.login.email'), ['code' => $code])->assertUnprocessable()->assertJsonPath('reason', 'invalid_credentials');

        $this->assertGuest();
        expect(DB::table('users')->where('id', $user->id)->value('email_verified_at'))->toBeNull();
    });

    it('cancels an email change whoever registered the address asked for, once its owner verifies it by email', function () {
        $this->user->forceFill(['email_verified_at' => null])->saveQuietly();
        $change = tap(new PendingChange([
            'attribute' => 'email',
            'value' => 'theirs@example.com',
            'confirm_token' => PendingChange::hashToken('confirm'),
            'revert_token' => PendingChange::hashToken('revert'),
            'expires_at' => now()->addDay(),
        ]), fn (PendingChange $change) => $change->authenticatable()->associate($this->user)->save());

        askForCode();
        $this->postJson(route('keyring.login.email'), ['code' => emailedSignIn($this->user)['code']])->assertOk();

        expect($change->fresh()->isPending())->toBeFalse()
            ->and($this->user->fresh()->hasVerifiedEmail())->toBeTrue();
    });

    it('counts guesses at a sign-in whose account can\'t use it any more, so it runs out as one with no account does', function () {
        $this->user->forceFill(['email_verified_at' => null])->saveQuietly();
        askForCode();
        Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create();

        foreach (range(1, 5) as $guess) {
            $this->postJson(route('keyring.login.email'), ['code' => '0000000'.$guess])->assertJsonPath('reason', 'invalid_credentials');
        }

        $this->postJson(route('keyring.login.email'), ['code' => '00000000'])->assertJsonPath('reason', 'too_many_codes');
    });

    it('lets in an unverified account whose only row is an emailed code\'s, left aside while codes sign in', function () {
        $this->user->forceFill(['email_verified_at' => null])->saveQuietly();
        Authenticator::factory()->emailCode()->for($this->user, 'authenticatable')->create();

        askForCode();
        $this->postJson(route('keyring.login.email'), ['code' => emailedSignIn($this->user)['code']])->assertOk();

        expect($this->user->fresh()->hasVerifiedEmail())->toBeTrue();
    });

    it('signs out whoever registered the address once its owner verifies it by email', function () {
        $this->user->forceFill(['email_verified_at' => null])->saveQuietly();
        $other = emailSignInOtherSession($this->user);

        askForCode();
        $this->postJson(route('keyring.login.email'), ['code' => emailedSignIn($this->user)['code']])->assertOk();

        expect(app(SessionRegistry::class)->find($other)->revokedAt)->not->toBeNull();
    });

    it('counts guesses once the code has expired, as for an address with no account', function () {
        config(['keyring.pending_logins.keep_for' => '1h']);
        askForCode();
        $this->travel(11)->minutes();

        foreach (range(1, 5) as $guess) {
            $this->postJson(route('keyring.login.email'), ['code' => '0000000'.$guess])->assertUnprocessable();
        }

        $this->postJson(route('keyring.login.email'), ['code' => '00000000'])->assertJsonPath('reason', 'too_many_codes');
    });

    it('keeps a sign-in of the same shape and length with an account or without', function () {
        taylor(['name' => 'Other', 'email' => 'other@example.com', 'id' => 7]);
        askForCode('other@example.com');
        $known = app(EmailSignIns::class)->current();
        askForCode('nobod@example.com');
        $unknown = app(EmailSignIns::class)->current();

        expect(array_keys($unknown))->toBe(array_keys($known))
            ->and(array_map(fn ($value) => strlen((string) $value), $unknown))->toEqual(array_map(fn ($value) => strlen((string) $value), $known));
    });

    it('caps the guesses at an address and its account at what its codes could take, then answers as running out', function () {
        $throttle = app(Throttle::class);
        $guess = fn (?User $user, string $address = 'taylor@example.com') => $throttle->guessingSignIn(EmailCode::KEY, $address, $user, 5, request());

        foreach (range(1, 15) as $attempt) {
            expect($guess($this->user))->toBeFalse();
        }

        expect($guess($this->user))->toBeTrue()
            ->and($guess($this->user, 'alias@example.com'))->toBeTrue()
            ->and($guess(null, 'alias@example.com'))->toBeFalse();

        askForCode();
        $this->postJson(route('keyring.login.email'), ['code' => '00000000'])->assertJsonPath('reason', 'too_many_codes');
    });

    it('looks the account up, and counts its guesses, only inside the timebox', function (string $email) {
        $timebox = new class extends Timebox
        {
            public static bool $inside = false;

            public function call(callable $callback, int $microseconds)
            {
                self::$inside = true;

                try {
                    return parent::call($callback, 0);
                } finally {
                    self::$inside = false;
                }
            }
        };
        $this->app->bind(Timebox::class, $timebox::class);
        $outside = [];
        DB::listen(function ($query) use ($timebox, &$outside) {
            if (! $timebox::$inside && str_contains($query->sql, 'users')) {
                $outside[] = $query->sql;
            }
        });

        askForCode($email);

        foreach (range(1, 20) as $guess) {
            $this->postJson(route('keyring.login.email'), ['code' => '0000000'.($guess % 10)]);

            if (app(EmailSignIns::class)->current() === null) {
                askForCode($email);
            }
        }

        expect($outside)->toBe([]);
    })->with(['an account' => 'taylor@example.com', 'no account' => 'nobody@example.com']);

    it('sends an account three codes however its address is typed, then nothing, with the same answer', function () {
        Keyring::findUsersUsing(fn ($request) => User::query()->where('email', 'taylor@example.com')->first());

        foreach (['taylor@example.com', 'taylor@example.com', 'alias@example.com', 'other@example.com'] as $email) {
            askForCode($email)->assertOk();
        }

        Notification::assertSentToTimes($this->user, VerificationCode::class, 3);
    });

    // A known browser's codes and guesses are counted apart from everyone
    // else's, in a key no typed address can spell.
    it('keeps the codes of the account\'s known browsers apart from everyone else\'s, whatever address they type', function (string $typed) {
        $device = emailSignInDevice();

        foreach (range(1, 3) as $ask) {
            askForCode($typed)->assertOk();
        }

        askForCode($typed)->assertTooManyRequests();

        $this->withCredentials()->withCookie('known_device', $device)
            ->postJson(route('keyring.login.email.send'), ['email' => 'taylor@example.com'])
            ->assertOk();

        Notification::assertSentToTimes($this->user, VerificationCode::class, $typed === 'taylor@example.com' ? 5 : 2);
        // The ports' key, so they share counts in one cache.
        expect(app(RateLimiter::class)->attempts('keyring-send:'.sha1('email-code|sign-in-known|taylor@example.com')))->toBe(1);
    })->with(['an address typed to look like theirs' => 'taylor@example.com|known', 'the address itself' => 'taylor@example.com']);

    it('keeps the guesses of the account\'s known browsers apart from an address typed to look like theirs', function () {
        $known = Request::create('/login/email-code', 'POST', cookies: ['known_device' => emailSignInDevice()]);
        $throttle = app(Throttle::class);

        foreach (range(1, 15) as $guess) {
            $throttle->guessingSignIn(EmailCode::KEY, 'taylor@example.com|known', null, 5, request());
        }

        expect($throttle->guessingSignIn(EmailCode::KEY, 'taylor@example.com|known', null, 5, request()))->toBeTrue()
            ->and($throttle->guessingSignIn(EmailCode::KEY, 'taylor@example.com', $this->user, 5, $known))->toBeFalse();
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

        Notification::assertSentTo($this->user, VerificationCode::class, fn (VerificationCode $notification) => $notification->withoutPassword
            && ! str_contains(renderedMail($notification->toMail($this->user))['text'], 'change your password'));
        $this->postJson(route('keyring.confirm.verify', 'email-code'), ['code' => emailedSignIn($this->user)['code']])->assertOk();
    });

    it('can\'t be added or removed: every user has it', function () {
        // One begun while codes were a step after the password.
        Keyring::factors([Password::class, EmailCode::asExtraStep()]);
        $this->user->forceFill(['password' => 'password'])->saveQuietly();
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
        $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();
        Keyring::factors([EmailCode::asSignIn()]);
        $this->verifiedWith($this->user->keyring->refresh()->of(EmailCode::KEY)->sole());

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

    it('answers a guest, and a session that needs a fresh verification, with the same 404 on the password routes', function () {
        $this->putJson('/user/password', [])->assertNotFound();
        $this->deleteJson('/user/password', [])->assertNotFound();

        $this->actingAs($this->user)->putJson('/user/password', [])->assertNotFound();
        $this->actingAs($this->user)->deleteJson('/user/password', [])->assertNotFound();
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
