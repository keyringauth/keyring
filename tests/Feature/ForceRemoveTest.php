<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password as PasswordBroker;
use Keyring\Changes\AuthenticatorChanges;
use Keyring\Contracts\ResetsUserPasswords;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Models\Authenticator;
use Keyring\Models\FailureCount;
use Keyring\Models\SignInChange;
use Keyring\Notifications\AuthenticatorRemoved as AuthenticatorRemovedNotice;
use Keyring\Tests\Fixtures\SingleSignOn;

// Your own code removing sign-in methods once it knows who it's dealing
// with, such as after a password reset: everything Keyring's own removal
// does, whatever the policy, the freeze or the password would say.
beforeEach(function () {
    Keyring::factors([Password::class, Totp::class, WebAuthn::passkeys(), RecoveryCodes::class, SingleSignOn::class]);
    Notification::fake();
    $this->user = taylor();
});

it('removes an authenticator as Keyring\'s own removal does, and says so', function () {
    $totp = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();
    $passkey = Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create();
    FailureCount::query()->create(['authenticatable_type' => $this->user->getMorphClass(), 'authenticatable_id' => $this->user->getKey(), 'factor' => 'totp', 'authenticator' => $totp->id, 'failures' => 3]);

    $removed = app(AuthenticatorChanges::class)->forceRemove($this->user, $totp->id);

    expect(array_map(fn (Authenticator $authenticator) => $authenticator->id, $removed))->toBe([$totp->id])
        ->and(Authenticator::query()->pluck('id')->all())->toBe([$passkey->id])
        ->and(FailureCount::query()->count())->toBe(0)
        ->and(loggedTypes())->toBe(['authenticator_removed'])
        // It was established, so the freeze starts over.
        ->and(SignInChange::query()->count())->toBe(1);
    Notification::assertSentTo($this->user, AuthenticatorRemovedNotice::class);
});

it('removes the last second factor without the password, and its recovery codes with it', function () {
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    $codes = Authenticator::factory()->recoveryCodes()->for($this->user, 'authenticatable')->create();

    $removed = app(AuthenticatorChanges::class)->forceRemove($this->user, $totp->id);

    expect(array_map(fn (Authenticator $authenticator) => $authenticator->id, $removed))->toBe([$totp->id, $codes->id])
        ->and(Authenticator::query()->count())->toBe(0)
        // Announced once, as the user's own removal of it is.
        ->and(loggedTypes())->toBe(['authenticator_removed']);
    Notification::assertSentToTimes($this->user, AuthenticatorRemovedNotice::class, 1);
});

it('stops trusting the user\'s devices', function () {
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    $device = $this->user->devices()->forceCreate(['token_hash' => hash('sha256', 'trusted'), 'trusted_until' => now()->addDay()]);

    app(AuthenticatorChanges::class)->forceRemove($this->user, $totp->id);

    expect($device->refresh()->trusted_until)->toBeNull();
});

it('removes an established authenticator while the account is frozen', function () {
    $totp = Authenticator::factory()->totp()->established()->for($this->user, 'authenticatable')->create();
    Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create();

    expect(app(AuthenticatorChanges::class)->frozen($this->user))->not->toBeNull()
        ->and(app(AuthenticatorChanges::class)->forceRemove($this->user, $totp->id))->toHaveCount(1);
});

it('removes nothing for an authenticator that isn\'t the user\'s', function () {
    $theirs = Authenticator::factory()->totp()->for(taylor(['email' => 'other@example.com']), 'authenticatable')->create();

    expect(app(AuthenticatorChanges::class)->forceRemove($this->user, $theirs->id))->toBe([])
        ->and(Authenticator::query()->count())->toBe(1)
        ->and(loggedTypes())->toBe([]);
});

it('removes every authenticator of one factor, or every one the user has', function () {
    $google = Authenticator::factory()->sso(subject: '1')->for($this->user, 'authenticatable')->create();
    $github = Authenticator::factory()->sso(subject: '2')->for($this->user, 'authenticatable')->create();
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    $codes = Authenticator::factory()->recoveryCodes()->for($this->user, 'authenticatable')->create();
    $theirs = Authenticator::factory()->sso(subject: '3')->for(taylor(['email' => 'other@example.com']), 'authenticatable')->create();

    $links = app(AuthenticatorChanges::class)->forceRemoveFactor($this->user, 'sso');

    expect(collect($links)->pluck('id')->sort()->values()->all())->toBe(collect([$google->id, $github->id])->sort()->values()->all())
        ->and(Authenticator::query()->pluck('id')->sort()->values()->all())->toBe(collect([$totp->id, $codes->id, $theirs->id])->sort()->values()->all());

    $rest = app(AuthenticatorChanges::class)->forceRemoveAll($this->user);

    expect(collect($rest)->pluck('id')->sort()->values()->all())->toBe(collect([$totp->id, $codes->id])->sort()->values()->all())
        ->and(Authenticator::query()->pluck('id')->all())->toBe([$theirs->id])
        // One for each link and one for the app, whose recovery codes went with it.
        ->and(loggedTypes())->toHaveCount(3);
});

it('refuses to remove every one of no factor rather than removing every one', function () {
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();

    expect(fn () => app(AuthenticatorChanges::class)->forceRemoveFactor($this->user, ''))
        ->toThrow(InvalidArgumentException::class, 'forceRemoveAll()')
        ->and(Authenticator::query()->pluck('id')->all())->toBe([$totp->id])
        ->and(loggedTypes())->toBe([]);
});

it('refuses a factor passed to forceRemoveAll() rather than removing every one', function () {
    $google = Authenticator::factory()->sso(subject: '1')->for($this->user, 'authenticatable')->create();
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();

    // As the earlier, unreleased forceRemoveAll($user, $factor) was called.
    expect(fn () => app(AuthenticatorChanges::class)->forceRemoveAll(...[$this->user, 'sso']))
        ->toThrow(ArgumentCountError::class, 'forceRemoveFactor()')
        ->and(Authenticator::query()->pluck('id')->sort()->values()->all())->toBe(collect([$google->id, $totp->id])->sort()->values()->all())
        ->and(loggedTypes())->toBe([]);
});

it('matches the factor exactly, whatever the database\'s collation', function () {
    $google = Authenticator::factory()->sso(subject: '1')->for($this->user, 'authenticatable')->create();

    expect(app(AuthenticatorChanges::class)->forceRemoveFactor($this->user, 'SSO'))->toBe([])
        ->and(Authenticator::query()->pluck('id')->all())->toBe([$google->id]);
});

it('removes unconfirmed authenticators too', function () {
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    $unconfirmed = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create(['confirmed_at' => null]);
    $key = Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create(['confirmed_at' => null]);

    $removed = app(AuthenticatorChanges::class)->forceRemove($this->user, $unconfirmed->id);

    expect(array_map(fn (Authenticator $authenticator) => $authenticator->id, $removed))->toBe([$unconfirmed->id])
        ->and(loggedTypes())->toBe(['authenticator_removed']);

    expect(collect(app(AuthenticatorChanges::class)->forceRemoveAll($this->user))->pluck('id')->sort()->values()->all())
        ->toBe(collect([$totp->id, $key->id])->sort()->values()->all())
        ->and(Authenticator::query()->count())->toBe(0);
});

it('removes one of a factor the app doesn\'t have, as one it counts on', function () {
    $key = Authenticator::factory()->securityKey()->established()->for($this->user, 'authenticatable')->create();
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();

    $removed = app(AuthenticatorChanges::class)->forceRemove($this->user, $key->id);

    expect(array_map(fn (Authenticator $authenticator) => $authenticator->id, $removed))->toBe([$key->id])
        ->and(Authenticator::query()->pluck('id')->all())->toBe([$totp->id])
        ->and(loggedTypes())->toBe(['authenticator_removed'])
        ->and(SignInChange::query()->count())->toBe(1);

    // And every one, the unknown among them.
    Authenticator::factory()->securityKey()->for($this->user, 'authenticatable')->create();

    expect(app(AuthenticatorChanges::class)->forceRemoveAll($this->user))->toHaveCount(2)
        ->and(Authenticator::query()->count())->toBe(0);
});

// The reset runs the app's action under its lock on the user, which
// removing takes as well: a transaction, so it nests.
it('removes every sign-in method from the app\'s own reset action', function () {
    Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    Authenticator::factory()->recoveryCodes()->for($this->user, 'authenticatable')->create();
    app()->instance(ResetsUserPasswords::class, new class implements ResetsUserPasswords
    {
        public function reset(Authenticatable&Model $user, array $input): void
        {
            $user->forceFill(['password' => Hash::make($input['password'])])->save();

            app(AuthenticatorChanges::class)->forceRemoveAll($user);
        }
    });
    $password = 'a-brand-new-long-password-1';

    $this->postJson(route('password.update'), ['token' => PasswordBroker::broker()->createToken($this->user), 'email' => $this->user->email, 'password' => $password, 'password_confirmation' => $password])
        ->assertOk();

    expect(Authenticator::query()->count())->toBe(0)
        ->and(loggedTypes())->toContain('authenticator_removed');
});
