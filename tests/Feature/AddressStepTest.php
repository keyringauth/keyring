<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Keyring\Changes\AuthenticatorChanges;
use Keyring\Enums\Assurance;
use Keyring\Enums\Category;
use Keyring\Enums\FreezeReason;
use Keyring\Events\EnrollmentRefused;
use Keyring\Exceptions\PasswordRequired;
use Keyring\Facades\Keyring;
use Keyring\Factors\EmailCode;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\Totp;
use Keyring\Login\Requirement;
use Keyring\Models\Authenticator;
use Keyring\Models\SignInChange;
use Keyring\Notifications\VerificationCode;
use Keyring\Support\AddressStep;
use Keyring\Tests\Fixtures\SingleSignOn;
use Keyring\Tests\Fixtures\SmsCode;

/**
 * A code by text message as a step at sign in, like an emailed code, but
 * to a number given when it's added rather than the account's own address.
 */
class SmsAddressStep extends SmsCode
{
    public function categories(Authenticator $authenticator): array
    {
        return [Category::Address];
    }
}

/**
 * The same step, one per user, so adding another replaces it.
 */
class OneSmsAddressStep extends SmsAddressStep
{
    public function multiple(): bool
    {
        return false;
    }
}

/**
 * An emailed code an app sends somewhere of its own choosing.
 */
class ForwardedEmailCode extends EmailCode {}

// A step to an address of its own goes wherever whoever added it said. From
// a copy of a session, that's the attacker's number, and every sign in after
// would need a code sent there. So it's guarded as a factor is, though it
// never counts as one.
beforeEach(function () {
    Notification::fake();
    SmsCode::$sent = [];
    Keyring::factors([Password::class, Totp::class, RecoveryCodes::class, EmailCode::asExtraStep(), SmsAddressStep::class]);
    Keyring::require(Requirement::aal2()->ifEnrolled());

    $this->user = taylor();
});

function passwordStepFor(string $email = 'taylor@example.com'): void
{
    test()->post('/login', ['email' => $email, 'password' => 'password']);
}

it('is a step to an address of its own, where an emailed code isn\'t', function () {
    $sms = Keyring::factor('sms');
    $email = Keyring::factor('email-code');

    expect(AddressStep::bringsItsOwnAddress($sms, new Authenticator(['factor' => 'sms'])))->toBeTrue()
        ->and(AddressStep::bringsItsOwnAddress($email, new Authenticator(['factor' => 'email-code'])))->toBeFalse()
        ->and(AddressStep::bringsItsOwnAddress(Keyring::factor('totp'), new Authenticator(['factor' => 'totp'])))->toBeFalse()
        // A subclass may send its codes anywhere, so it fails closed.
        ->and(AddressStep::bringsItsOwnAddress(ForwardedEmailCode::asExtraStep(), new Authenticator(['factor' => 'email-code'])))->toBeTrue();
});

it('takes the password to add on a password-only account', function () {
    Event::fake([EnrollmentRefused::class]);
    $this->actingAs($this->user)->withAssurance(Assurance::AAL1);

    expect(app(AuthenticatorChanges::class)->needsPassword($this->user, Keyring::factor('sms')))->toBeTrue()
        ->and(app(AuthenticatorChanges::class)->needsPassword($this->user, Keyring::factor('email-code')))->toBeFalse();

    $this->postJson(route('keyring.authenticators.store', 'sms'), ['phone' => '+447700900666'])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['password' => __('keyring::keyring.password_to_add_factor')]);

    Event::assertDispatched(EnrollmentRefused::class, fn (EnrollmentRefused $event) => $event->reason === 'password' && $event->factor === 'sms');
    expect(SmsCode::$sent)->toBeEmpty()
        ->and($this->user->keyring->refresh()->of('sms'))->toBeEmpty();

    // The owner still signs in with the password alone.
    $this->post('/logout');
    $this->flushSession();
    passwordStepFor();
    $this->assertAuthenticatedAs($this->user);
});

it('is asked for at once when the owner added it with the password', function () {
    $this->actingAs($this->user)->withAssurance(Assurance::AAL1);

    $this->postJson(route('keyring.authenticators.store', 'sms'), ['password' => 'password', 'phone' => '+447700900001'])->assertOk();
    $this->postJson(route('keyring.authenticators.confirm', 'sms'), ['code' => SmsCode::$sent['+447700900001']])->assertOk();

    $sms = $this->user->keyring->refresh()->of('sms')->sole();
    expect($sms->meta(AuthenticatorChanges::ADDED_WITHOUT_PASSWORD))->toBeNull()
        // A step, not a factor, so no recovery codes come with it.
        ->and($this->user->keyring->of('recovery'))->toBeEmpty();

    $this->post('/logout');
    $this->flushSession();
    passwordStepFor();

    $this->assertGuest();
    $this->inertia()->get(route('keyring.login.challenge'))->assertJsonPath('props.factor', 'sms');
});

it('isn\'t asked for until it\'s established when it was added without the password', function () {
    $this->freezeSecond();
    // Added before the account had a password to ask for, so nothing
    // checked who added it.
    Keyring::withoutProtection(fn () => $this->user->forceFill(['password' => null])->save());
    app(AuthenticatorChanges::class)->add($this->user, Keyring::factor('sms'), Authenticator::factory()->make(['factor' => 'sms', 'name' => 'Phone', 'secret' => '+447700900666']));
    Keyring::withoutProtection(fn () => $this->user->forceFill(['password' => 'password'])->save());

    $sms = $this->user->keyring->refresh()->of('sms')->sole();
    expect($sms->meta(AuthenticatorChanges::ADDED_WITHOUT_PASSWORD))->toBeTrue()
        ->and($this->user->keyring->isEstablished($sms))->toBeFalse()
        ->and($this->user->keyring->established()->of('sms'))->toBeEmpty()
        // It's new, so the account is frozen as for a new factor.
        ->and(app(AuthenticatorChanges::class)->frozen($this->user)?->reason)->toBe(FreezeReason::NewAuthenticator);

    // Only the password, while it's new.
    passwordStepFor();
    $this->assertAuthenticatedAs($this->user);
    expect(SmsCode::$sent)->toBeEmpty();

    $this->post('/logout');
    $this->flushSession();

    // Once the account has had it a while, it's asked for.
    $this->travel(7)->days();
    $this->travel(1)->second();

    passwordStepFor();
    $this->assertGuest();
    $this->inertia()->get(route('keyring.login.challenge'))->assertJsonPath('props.factor', 'sms');
});

it('leaves an emailed code as it was: added without the password and asked for at once', function () {
    $this->actingAs($this->user)->withAssurance(Assurance::AAL1);

    $this->postJson(route('keyring.authenticators.store', 'email-code'))->assertOk();
    $code = null;
    Notification::assertSentTo($this->user, VerificationCode::class, function (VerificationCode $notification) use (&$code) {
        $code = $notification->code;

        return true;
    });
    $this->postJson(route('keyring.authenticators.confirm', 'email-code'), ['code' => $code])->assertOk();

    $email = $this->user->keyring->refresh()->of('email-code')->sole();
    expect($email->meta(AuthenticatorChanges::ADDED_WITHOUT_PASSWORD))->toBeNull()
        ->and($this->user->keyring->isEstablished($email))->toBeTrue()
        ->and(app(AuthenticatorChanges::class)->frozen($this->user))->toBeNull();

    $this->post('/logout');
    $this->flushSession();
    passwordStepFor();

    $this->assertGuest();
    $this->inertia()->get(route('keyring.login.challenge'))->assertJsonPath('props.factor', 'email-code');
});

it('refuses your own code adding one to a password-only account without saying it made sure who it\'s adding for', function () {
    Event::fake([EnrollmentRefused::class]);
    $factor = Keyring::factor('sms');

    expect(fn () => app(AuthenticatorChanges::class)->add($this->user, $factor, Authenticator::factory()->make(['factor' => 'sms', 'name' => 'Phone', 'secret' => '+447700900666'])))
        ->toThrow(PasswordRequired::class, __('keyring::keyring.password_to_add_factor'));

    Event::assertDispatched(EnrollmentRefused::class, fn (EnrollmentRefused $event) => $event->reason === 'password' && $event->factor === 'sms');
    expect(Authenticator::query()->count())->toBe(0);
});

describe('an established one', function () {
    beforeEach(function () {
        // Signs in with an identity provider alone, so there's no password
        // to ask for: only the freeze stands in the way.
        SingleSignOn::$vouchedFor = null;
        Keyring::factors([SingleSignOn::class, OneSmsAddressStep::class]);
        Keyring::withoutProtection(fn () => $this->user->forceFill(['password' => null])->save());
        $this->sms = Authenticator::factory()->established()->for($this->user, 'authenticatable')->create(['factor' => 'sms', 'name' => 'Phone', 'secret' => '+447700900001']);

        // Something established was just taken off the account.
        SignInChange::query()->create(['authenticatable_type' => $this->user->getMorphClass(), 'authenticatable_id' => $this->user->getKey(), 'changed_at' => now()]);

        // Fresh from signing in with both.
        $this->actingAs($this->user)->verifiedWith($this->user->keyring->of('sso')->sole(), $this->sms);
    });

    it('can\'t be removed, renamed or replaced from a fresh session while the account is frozen', function () {
        $this->deleteJson(route('keyring.authenticators.destroy', $this->sms->id))
            ->assertUnprocessable()
            ->assertJsonPath('frozen.reason', 'recent-change');
        $this->patchJson(route('keyring.authenticators.update', $this->sms->id), ['name' => 'Their phone'])
            ->assertUnprocessable()
            ->assertJsonPath('frozen.reason', 'recent-change');
        $this->postJson(route('keyring.authenticators.store', 'sms'), ['phone' => '+447700900666'])
            ->assertUnprocessable()
            ->assertJsonPath('frozen.reason', 'recent-change');

        expect(SmsCode::$sent)->toBeEmpty()
            ->and($this->user->keyring->refresh()->of('sms')->sole()->secret)->toBe('+447700900001');
    });

    it('can be once the freeze is over', function () {
        $this->travel(7)->days();
        $this->travel(1)->second();
        $this->verifiedWith($this->user->keyring->refresh()->of('sso')->sole(), $this->sms);

        $this->deleteJson(route('keyring.authenticators.destroy', $this->sms->id))->assertOk();
    });
});
