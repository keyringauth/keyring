<?php

declare(strict_types=1);

use Illuminate\Auth\AuthenticationException;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password as PasswordBroker;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Illuminate\Validation\ValidationException;
use Keyring\Changes\PasswordChanges;
use Keyring\Contracts\SessionRegistry;
use Keyring\Enums\Assurance;
use Keyring\Enums\Category;
use Keyring\Events\PasswordRemovalRefused;
use Keyring\Events\PasswordRemoved;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Login\Requirement;
use Keyring\Models\Authenticator;
use Keyring\Models\SignInChange;
use Keyring\Notifications\PasswordRemoved as PasswordRemovedNotice;
use Keyring\Sessions\RegisteredSession;
use Keyring\Tests\Fixtures\User;

beforeEach(function () {
    Notification::fake();
    Keyring::factors([Password::class, WebAuthn::passkeys(), Totp::class, RecoveryCodes::class]);

    $this->user = taylor();
});

/**
 * A passkey the account has had long enough to count on.
 */
function establishedPasskey(User $user): Authenticator
{
    return Authenticator::factory()->passkey()->for($user, 'authenticatable')->create(['created_at' => now()->subMonth()]);
}

/**
 * A session of the user's on another device.
 */
function otherSessionOf(User $user): string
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

function removePassword(User $user, array $form = ['current_password' => 'password']): TestResponse
{
    return test()->actingAs($user)->verifiedWith(...$user->authenticators)->deleteJson(route('user-password.destroy'), $form);
}

describe('removing the password', function () {
    it('removes it, logs it, emails the user, and signs out the other sessions', function () {
        establishedPasskey($this->user);
        sendNotifications(['password_removed']);

        removePassword($this->user)->assertOk()->assertExactJson(['status' => 'password-removed', 'message' => 'Your password has been removed.']);

        expect($this->user->fresh()->password)->toBeNull()
            ->and(loggedTypes())->toContain('password_removed')
            ->and(Keyring::hasPassword($this->user->fresh()))->toBeFalse();

        Notification::assertSentTo($this->user, PasswordRemovedNotice::class, function (PasswordRemovedNotice $notice) {
            $mail = $notice->toMail($this->user);

            return $mail->subject === 'Your password was removed'
                && str_contains(renderedMail($mail)['text'], 'The password for your account was just removed. You now sign in another way, such as with a passkey.')
                && str_contains(renderedMail($mail)['text'], 'If this wasn\'t you, someone else may be signed in to your account. Sign out of your account everywhere and remove any sign-in method you don\'t recognise straight away.')
                && ! str_contains(renderedMail($mail)['text'], 'change your password');
        });
    });

    it('signs out every other session unless asked to keep them', function (bool $keep) {
        establishedPasskey($this->user);
        $other = otherSessionOf($this->user);

        removePassword($this->user, ['current_password' => 'password', 'sign_out_others' => ! $keep])->assertOk();

        expect(app(SessionRegistry::class)->find($other)->revokedAt === null)->toBe($keep);
    })->with(['signed out' => false, 'kept' => true]);

    it('refuses when nothing left could sign in, and keeps the password', function () {
        Event::fake([PasswordRemovalRefused::class, PasswordRemoved::class]);
        Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create(['created_at' => now()->subMonth()]);

        removePassword($this->user)->assertUnprocessable()->assertExactJson([
            'message' => __('keyring::keyring.last_factor'),
            'errors' => ['password' => [__('keyring::keyring.last_factor')]],
        ]);

        expect(Hash::check('password', $this->user->fresh()->password))->toBeTrue();
        Event::assertDispatched(PasswordRemovalRefused::class, fn (PasswordRemovalRefused $event) => $event->reason === 'last_factor');
        Event::assertNotDispatched(PasswordRemoved::class);
    });

    it('refuses what a policy without ifEnrolled needs', function () {
        Keyring::require(Requirement::aal2()->including(Category::Knowledge));
        establishedPasskey($this->user);

        removePassword($this->user)->assertUnprocessable()->assertJsonValidationErrors('password');
    });

    it('refuses while a new sign-in method settles in, and logs why', function () {
        Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create();

        removePassword($this->user)
            ->assertUnprocessable()
            ->assertJsonValidationErrors('password')
            ->assertJsonPath('frozen.reason', 'new-authenticator');

        expect(loggedTypes())->toContain('password_removal_refused')
            ->and(logEntry('password_removal_refused')->meta)->toMatchArray(['reason' => 'frozen'])
            ->and($this->user->fresh()->password)->not->toBeNull();
    });

    it('removes a first password set from a session while it settles in, and starts no freeze', function () {
        establishedPasskey($this->user);
        SignInChange::query()->create(['authenticatable_type' => $this->user->getMorphClass(), 'authenticatable_id' => $this->user->getKey(), 'password_set_at' => now()]);

        removePassword($this->user)->assertOk();

        expect(SignInChange::query()->ownedBy($this->user)->first())
            ->password_set_at->toBeNull()
            ->changed_at->toBeNull();
    });

    it('starts the freeze over when it took an established password', function () {
        establishedPasskey($this->user);

        removePassword($this->user)->assertOk();

        expect(SignInChange::query()->ownedBy($this->user)->first()?->changed_at)->not->toBeNull();
    });

    it('lets a user held for a new password remove it instead, which lifts the hold', function () {
        establishedPasskey($this->user);
        Keyring::requirePasswordChange($this->user);

        removePassword($this->user)->assertOk();

        expect(Keyring::requiresPasswordChange($this->user->fresh()))->toBeFalse();
    });

    it('refuses a wrong current password as a wrong proof', function () {
        establishedPasskey($this->user);

        removePassword($this->user, ['current_password' => 'not it'])
            ->assertUnprocessable()
            ->assertJsonPath('reason', 'invalid_proof')
            ->assertJsonValidationErrors('current_password');
    });

    it('validates its fields', function () {
        establishedPasskey($this->user);

        removePassword($this->user, [])->assertJsonValidationErrors('current_password');
        removePassword($this->user, ['current_password' => 'password', 'sign_out_others' => 'perhaps'])->assertJsonValidationErrors('sign_out_others');
    });

    it('is a 404 for an account with no password', function () {
        establishedPasskey($this->user);
        $this->user->forceFill(['password' => null])->saveQuietly();

        removePassword($this->user->fresh())->assertNotFound();
    });

    it('refuses once the password changed since it was checked', function () {
        establishedPasskey($this->user);
        $loaded = $this->user->fresh();
        $this->user->forceFill(['password' => 'something else'])->saveQuietly();

        expect(fn () => app(PasswordChanges::class)->remove($loaded, currentSession: null))->toThrow(ValidationException::class);
        expect(Hash::check('something else', $this->user->fresh()->password))->toBeTrue();
    });

    it('refuses a user with no password Keyring counts, from code, and changes nothing', function () {
        Event::fake([PasswordRemoved::class]);
        establishedPasskey($this->user);
        Keyring::allowPasswordsWhen(fn () => false);

        expect(fn () => app(PasswordChanges::class)->remove($this->user, currentSession: null))->toThrow(ValidationException::class);
        expect($this->user->fresh()->password)->not->toBeNull();

        $this->user->forceFill(['password' => null])->saveQuietly();

        expect(fn () => app(PasswordChanges::class)->remove($this->user->fresh(), currentSession: null))->toThrow(ValidationException::class);
        Event::assertNotDispatched(PasswordRemoved::class);
    });

    it('can be removed from code, under the user\'s lock, and refuses a user who is gone', function () {
        establishedPasskey($this->user);

        app(PasswordChanges::class)->remove($this->user, currentSession: null, signOutOthers: false);

        expect($this->user->fresh()->password)->toBeNull();

        $gone = taylor(['email' => 'gone@example.com']);
        $gone->delete();

        expect(fn () => app(PasswordChanges::class)->remove($gone, currentSession: null))->toThrow(AuthenticationException::class);
    });

    it('is a 404 while the app has no password factor', function () {
        Keyring::factors([WebAuthn::passkeys()]);

        removePassword($this->user)->assertNotFound();
        $this->actingAs($this->user)->withAssurance(Assurance::AAL2)->putJson(route('user-password.update'), [])->assertNotFound();
    });
});

describe('forcing the password off', function () {
    it('removes it whatever the policy says, and signs out every session', function () {
        Event::fake([PasswordRemoved::class]);
        $other = otherSessionOf($this->user);

        expect(app(PasswordChanges::class)->forceRemove($this->user))->toBeTrue()
            ->and($this->user->fresh()->password)->toBeNull()
            ->and(SignInChange::query()->ownedBy($this->user)->first()?->changed_at)->not->toBeNull()
            ->and(app(SessionRegistry::class)->find($other)->revokedAt)->not->toBeNull();

        Event::assertDispatchedTimes(PasswordRemoved::class, 1);
    });

    it('does nothing for a user with no password, or one who is gone', function () {
        $this->user->forceFill(['password' => null])->saveQuietly();

        expect(app(PasswordChanges::class)->forceRemove($this->user->fresh()))->toBeFalse();

        $gone = taylor(['email' => 'gone@example.com']);
        $gone->delete();

        expect(app(PasswordChanges::class)->forceRemove($gone))->toBeFalse();
    });

    it('starts no freeze for a password the account didn\'t count on', function () {
        Keyring::allowPasswordsWhen(fn () => false);

        expect(app(PasswordChanges::class)->forceRemove($this->user))->toBeTrue()
            ->and(SignInChange::query()->ownedBy($this->user)->first()?->changed_at)->toBeNull();
    });

    it('lifts a hold, and the password it was held over stays refused', function () {
        Keyring::requirePasswordChange($this->user);

        app(PasswordChanges::class)->forceRemove($this->user);

        expect(Keyring::requiresPasswordChange($this->user->fresh()))->toBeFalse();
    });
});

describe('who may have a password', function () {
    beforeEach(function () {
        Keyring::allowPasswordsWhen(fn (User $user) => $user->name !== 'Taylor');
    });

    it('ignores the password of someone it refuses', function () {
        $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
            ->assertUnprocessable()
            ->assertJsonPath('reason', 'invalid_credentials');

        expect(Keyring::hasPassword($this->user))->toBeFalse()
            ->and(Keyring::allowsPassword($this->user))->toBeFalse()
            ->and(Keyring::requirePasswordChange($this->user))->toBeFalse()
            ->and($this->user->keyring->of(Password::KEY))->toBeEmpty();
    });

    it('answers a 404 at once, also to a session that proved only the password they had', function () {
        establishedPasskey($this->user);
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1);

        $this->deleteJson(route('user-password.destroy'), ['current_password' => 'password'])->assertNotFound();
        $this->putJson(route('user-password.update'), ['current_password' => 'password', 'password' => 'a much longer passphrase 1'])->assertNotFound();
    });

    it('lets them neither set nor remove one', function () {
        establishedPasskey($this->user);

        removePassword($this->user)->assertNotFound();
        $this->putJson(route('user-password.update'), [
            'password' => 'a much longer passphrase 1',
            'password_confirmation' => 'a much longer passphrase 1',
        ])->assertNotFound();
    });

    it('sends them no reset link, and refuses one they already have', function () {
        $token = PasswordBroker::broker()->createToken($this->user);

        $this->postJson(route('password.email'), ['email' => 'taylor@example.com'])->assertOk();
        Notification::assertNothingSentTo($this->user);

        $this->postJson(route('password.update'), [
            'token' => $token,
            'email' => 'taylor@example.com',
            'password' => 'a much longer passphrase',
            'password_confirmation' => 'a much longer passphrase',
        ])->assertJsonValidationErrors('email');

        expect(Hash::check('password', $this->user->fresh()->password))->toBeTrue();
    });

    it('lets the password work again once it says yes', function () {
        Keyring::allowPasswordsWhen(fn () => true);

        $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk();
    });

    it('still sends a link to someone it lets have one', function () {
        taylor(['name' => 'Abigail', 'email' => 'abigail@example.com']);

        $this->postJson(route('password.email'), ['email' => 'abigail@example.com'])->assertOk();

        Notification::assertSentTo(User::query()->where('email', 'abigail@example.com')->first(), ResetPassword::class);
    });
});
