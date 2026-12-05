<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Illuminate\Hashing\BcryptHasher;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Timebox;
use Illuminate\Testing\TestResponse;
use Keyring\Changes\PasswordChanges;
use Keyring\Contracts\ResetsUserPasswords;
use Keyring\Contracts\SessionRegistry;
use Keyring\Enums\Assurance;
use Keyring\Events\FactorVerified;
use Keyring\Events\PasswordChanged as PasswordChangedEvent;
use Keyring\Facades\Keyring;
use Keyring\Features;
use Keyring\Models\Authenticator;
use Keyring\Notifications\PasswordChanged;
use Keyring\Sessions\RegisteredSession;
use Keyring\Tests\Fixtures\User;

beforeEach(function () {
    $this->plain = User::create(['name' => 'Plain', 'email' => 'plain@example.com', 'password' => 'password', 'email_verified_at' => now()]);
    $this->mfa = User::create(['name' => 'Mfa', 'email' => 'mfa@example.com', 'password' => 'password', 'email_verified_at' => now()]);
    Authenticator::factory()->totp()->for($this->mfa, 'authenticatable')->create();
});

it('answers a bad token the same way whether or not the account exists or has mfa', function () {
    $errors = collect(['plain@example.com', 'mfa@example.com', 'nobody@example.com'])->map(function (string $email) {
        $this->post(route('password.update'), ['token' => 'bogus', 'email' => $email, 'password' => 'tenchars12', 'password_confirmation' => 'tenchars12']);

        return $this->sessionErrors()->toArray();
    });

    expect($errors->unique()->count())->toBe(1)
        ->and($errors->first())->toHaveKey('email')->not->toHaveKey('password');
});

// The broker hashes a token only for an address with a link outstanding, and
// its own wait is 200ms on a timebox that a completed reset switches off for
// as long as the broker lives. Every refusal waits out Keyring's instead.
it('holds every refused reset for the timebox, and lets a good one straight through', function () {
    config(['keyring.timebox' => '400ms']);

    $timebox = new class extends Timebox
    {
        /** @var list<array{int, bool}> */
        public static array $calls = [];

        public function call(callable $callback, int $microseconds)
        {
            $result = parent::call($callback, 0);
            self::$calls[] = [$microseconds, $this->earlyReturn];

            return $result;
        }
    };
    $this->app->bind(Timebox::class, $timebox::class);

    $reset = fn (string $email, string $token) => $this->post(route('password.update'), [
        'token' => $token, 'email' => $email, 'password' => 'a much longer passphrase', 'password_confirmation' => 'a much longer passphrase',
    ]);

    $good = Password::broker()->createToken($this->plain);
    Password::broker()->createToken($this->mfa);

    $reset('nobody@example.com', 'bogus');
    $reset('mfa@example.com', 'bogus');
    $reset('plain@example.com', $good)->assertSessionHasNoErrors();
    // After a reset has gone through on the same broker.
    $reset('plain@example.com', 'bogus');

    $keyrings = array_values(array_filter($timebox::$calls, fn (array $call) => $call[0] === 400_000));

    expect(array_column($keyrings, 1))->toBe([false, false, true, false]);
});

it('still applies the password rules once the token checks out', function () {
    $token = Password::broker()->createToken($this->plain);

    $this->post(route('password.update'), ['token' => $token, 'email' => 'plain@example.com', 'password' => 'tenchars12', 'password_confirmation' => 'tenchars12'])
        ->assertSessionHasErrors('password');

    $token = Password::broker()->createToken($this->mfa);

    $this->post(route('password.update'), ['token' => $token, 'email' => 'mfa@example.com', 'password' => 'tenchars12', 'password_confirmation' => 'tenchars12'])
        ->assertSessionHasNoErrors()
        ->assertRedirect(route('login'));
});

it('renders the reset page with a custom non-inertia page', function () {
    Keyring::page('reset-password', fn (array $props) => 'reset page for '.$props['email']);

    $this->get(route('password.reset', ['token' => 'abc', 'email' => 'plain@example.com']))
        ->assertOk()
        ->assertSee('reset page for plain@example.com')
        ->assertHeader('Referrer-Policy', 'no-referrer');
});

it('renders the reset page whatever the query string holds', function () {
    $this->inertia()->get('/reset-password/a-token?email[]=x')
        ->assertOk()
        ->assertJsonPath('props.email', '');
});

it('refuses a new password bcrypt can\'t hash, on a change and a reset', function () {
    $password = "correct horse\0battery staple";

    $this->actingAs($this->plain)->freshAt(now())->putJson(route('user-password.update'), [
        'current_password' => 'password',
        'password' => $password,
        'password_confirmation' => $password,
    ])->assertUnprocessable()->assertJsonValidationErrors('password');
    auth()->logout();

    $this->postJson(route('password.update'), ['token' => Password::broker()->createToken($this->plain), 'email' => 'plain@example.com', 'password' => $password, 'password_confirmation' => $password])
        ->assertUnprocessable()->assertJsonValidationErrors('password');
    expect(Hash::check('password', $this->plain->fresh()->password))->toBeTrue();
});

it('ends outstanding reset links when the password is changed', function (bool $signOutOthers) {
    $token = Password::broker()->createToken($this->plain);

    $this->actingAs($this->plain)->freshAt(now())->putJson(route('user-password.update'), [
        'current_password' => 'password',
        'password' => 'a brand new passphrase',
        'password_confirmation' => 'a brand new passphrase',
        'sign_out_others' => $signOutOthers,
    ])->assertOk();
    auth()->logout();

    $this->post(route('password.update'), ['token' => $token, 'email' => 'plain@example.com', 'password' => 'attacker set passphrase', 'password_confirmation' => 'attacker set passphrase'])
        ->assertSessionHasErrors('email');
    expect(Hash::check('a brand new passphrase', $this->plain->fresh()->password))->toBeTrue();

    // A link asked for afterwards still works.
    $token = Password::broker()->createToken($this->plain->fresh());
    $this->post(route('password.update'), ['token' => $token, 'email' => 'plain@example.com', 'password' => 'another brand new passphrase', 'password_confirmation' => 'another brand new passphrase'])
        ->assertRedirect(route('login'));
    expect(Hash::check('another brand new passphrase', $this->plain->fresh()->password))->toBeTrue();
})->with(['signing others out' => true, 'staying signed in elsewhere' => false]);

// OWASP ASVS 5.0.0, 6.3.7. Other notices wait for a verified address: this
// one doesn't, because the reset link went to it.
it('tells an account whose address was never verified that its password was reset', function () {
    Notification::fake();
    $this->plain->forceFill(['email_verified_at' => null])->save();

    // Any other change says nothing to an address nobody has proved.
    PasswordChangedEvent::dispatch($this->plain);
    Notification::assertNothingSent();

    $token = Password::broker()->createToken($this->plain);
    $this->post(route('password.update'), ['token' => $token, 'email' => 'plain@example.com', 'password' => 'a brand new passphrase', 'password_confirmation' => 'a brand new passphrase'])
        ->assertRedirect(route('login'));

    Notification::assertSentToTimes($this->plain, PasswordChanged::class, 1);
});

it('keeps a reset link working after a refused new password', function () {
    $token = Password::broker()->createToken($this->plain);

    $this->post(route('password.update'), ['token' => $token, 'email' => 'plain@example.com', 'password' => 'tenchars12', 'password_confirmation' => 'tenchars12'])
        ->assertSessionHasErrors('password');
    $this->post(route('password.update'), ['token' => $token, 'email' => 'plain@example.com', 'password' => 'a brand new passphrase', 'password_confirmation' => 'a brand new passphrase'])
        ->assertRedirect(route('login'));

    expect(Hash::check('a brand new passphrase', $this->plain->fresh()->password))->toBeTrue();
});

it('changes the password and deletes the user when resets are off and the token table was never migrated', function () {
    withFeatures([Features::updatePasswords()]);
    config(['auth.passwords.users.table' => 'never_migrated']);

    $this->actingAs($this->plain)->freshAt(now())->putJson(route('user-password.update'), [
        'current_password' => 'password',
        'password' => 'a brand new passphrase',
        'password_confirmation' => 'a brand new passphrase',
    ])->assertOk();
    $this->plain->fresh()->delete();

    expect(User::find($this->plain->id))->toBeNull();
});

// A reset signs out the sessions registered by then. A sign in that checked
// the old password just before is registered just after.
it('does not leave a sign in that was under way during a reset signed in', function () {
    $user = taylor();

    // The reset, start to finish, between the password check and the session.
    Event::listen(fn (FactorVerified $event) => app(PasswordChanges::class)->reset(
        $owner = $user->fresh(),
        fn () => $owner->forceFill(['password' => 'a-brand-new-long-password-1'])->save(),
    ));

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertSessionHasErrors(['email' => __('auth.failed')]);

    $this->assertGuest();
    expect(app(SessionRegistry::class)->forUser($user))->toBeEmpty();
});

// Checking a password can rehash it, which writes the typed password back.
// A reset that finished in between has stored a new one.
it('does not let a rehash put back the password a reset replaced while it was being checked', function () {
    $user = taylor();

    // A hasher that wants a rehash, and plays the whole reset just before it
    // checks: after the sign in loaded the user, before it saves anything.
    Hash::extend('racing', fn () => new class(['rounds' => 5]) extends BcryptHasher
    {
        public static ?Closure $before = null;

        public function check(#[SensitiveParameter] $value, $hashedValue, array $options = [])
        {
            [$before, self::$before] = [self::$before, null];
            $before?->__invoke();

            return parent::check($value, $hashedValue, $options);
        }
    });
    config(['hashing.driver' => 'racing']);

    Hash::driver()::$before = fn () => app(PasswordChanges::class)->reset(
        $owner = $user->fresh(),
        fn () => $owner->forceFill(['password' => 'a-brand-new-long-password-1'])->save(),
    );

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertSessionHasErrors(['email' => __('auth.failed')]);

    $this->assertGuest();
    expect(Hash::check('a-brand-new-long-password-1', $user->fresh()->password))->toBeTrue()
        ->and(app(SessionRegistry::class)->forUser($user))->toBeEmpty();
});

/**
 * A hasher that plays the given work just before its next check: after a
 * request has loaded the user, while it checks their current password, and
 * before it holds their row.
 */
function beforeNextHashCheck(Closure $work): void
{
    Hash::extend('racing', fn () => new class(['rounds' => 4]) extends BcryptHasher
    {
        public static ?Closure $before = null;

        public function check(#[SensitiveParameter] $value, $hashedValue, array $options = [])
        {
            [$before, self::$before] = [self::$before, null];
            $before?->__invoke();

            return parent::check($value, $hashedValue, $options);
        }
    });
    config(['hashing.driver' => 'racing']);

    Hash::driver()::$before = $work;
}

// The change checked the password the reset replaced. Saved anyway, it
// would put a password the owner never chose over the one they just did.
it('does not save a password change over a reset that finished while its current password was being checked', function () {
    $user = taylor();
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);

    beforeNextHashCheck(function () use ($user) {
        app(PasswordChanges::class)->reset(
            $owner = $user->fresh(),
            fn () => $owner->forceFill(['password' => 'a-brand-new-long-password-1'])->save(),
        );

        // The owner signs in again with the password they just chose.
        $now = now()->getTimestamp();
        app(SessionRegistry::class)->save(new RegisteredSession('owner', (string) $user->id, RegisteredSession::typeOf($user), 'web', null, Assurance::AAL1, null, null, $now, $now, $now + 3600));
    });

    $this->putJson(route('user-password.update'), [
        'current_password' => 'password',
        'password' => 'a passphrase the owner never chose',
        'password_confirmation' => 'a passphrase the owner never chose',
    ])->assertUnauthorized();

    expect(Hash::check('a-brand-new-long-password-1', $user->fresh()->password))->toBeTrue()
        ->and(app(SessionRegistry::class)->find('owner')?->isActive(now()->getTimestamp()))->toBeTrue();
});

// Another of the account's sessions changed the password and kept this one
// signed in. What this request checked is no longer the password.
it('does not save a password change over another that finished while its current password was being checked', function () {
    $user = taylor();
    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);

    beforeNextHashCheck(fn () => app(PasswordChanges::class)->change(
        $other = $user->fresh(),
        fn () => $other->forceFill(['password' => 'a-brand-new-long-password-1'])->save(),
        currentSession: null,
        signOutOthers: false,
    ));

    $this->putJson(route('user-password.update'), [
        'current_password' => 'password',
        'password' => 'a passphrase sent a moment later',
        'password_confirmation' => 'a passphrase sent a moment later',
    ])->assertUnprocessable()->assertJsonValidationErrors('current_password')->assertJsonPath('reason', 'invalid_proof');

    expect(Hash::check('a-brand-new-long-password-1', $user->fresh()->password))->toBeTrue();
    $this->assertAuthenticated();
});

it('does not leave a browser trusted by a sign in that a reset ended', function () {
    withFeatures([Features::resetPasswords(), Features::devices()]);
    config(['keyring.devices.trust_for' => '30d']);
    $totp = $this->mfa->authenticators()->where('factor', 'totp')->sole();

    $this->post('/login', ['email' => 'mfa@example.com', 'password' => 'password'])->assertRedirect(route('keyring.login.challenge'));

    // The reset, start to finish, between the code check and the session.
    Event::listen(fn (FactorVerified $event) => $event->authenticator->factor === 'totp' && app(PasswordChanges::class)->reset(
        $owner = $this->mfa->fresh(),
        fn () => $owner->forceFill(['password' => 'a-brand-new-long-password-1'])->save(),
    ));

    $this->post(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret), 'trust' => true]);

    $this->assertGuest();
    expect(Keyring::deviceModel()::query()->whereNotNull('trusted_until')->count())->toBe(0);
});

/**
 * An app's reset action of its own that only checks the new password and
 * saves it, without loading the keyring.
 */
class ResetOnlySavingPassword implements ResetsUserPasswords
{
    public function reset(Authenticatable&Model $user, array $input): void
    {
        $validated = Validator::make($input, ['password' => ['required', 'string', 'min:12', 'confirmed']])->validate();

        $user->forceFill(['password' => Hash::make($validated['password'])])->save();
    }
}

/**
 * Sign the account in from another browser, link it to an identity
 * provider, and send its reset link from a browser with no session. Returns
 * the response and what the other browser held.
 *
 * @return array{0: TestResponse, 1: array<string, mixed>, 2: Authenticator}
 */
function resetWhileSignedInElsewhere(User $user, ?Closure $before = null, string $password = 'a-brand-new-long-password-1'): array
{
    $user->forceFill(['remember_token' => 'old-remember-token'])->saveQuietly();
    browser()->post('/login', ['email' => $user->email, 'password' => 'password'])->assertRedirect('/dashboard');
    $elsewhere = session()->all();
    $link = Authenticator::factory()->sso()->for($user, 'authenticatable')->create(['created_at' => now()->subDays(30)]);
    $token = Password::broker()->createToken($user);

    $before?->__invoke();

    test()->flushSession();
    $response = browser()->post(route('password.update'), ['token' => $token, 'email' => $user->email, 'password' => $password, 'password_confirmation' => $password]);

    return [$response, $elsewhere, $link];
}

function expectSignedOutEverywhere(User $user, array $elsewhere, Authenticator $link): void
{
    $fresh = $user->fresh();

    expect(app(SessionRegistry::class)->forUser($fresh)->filter(fn (RegisteredSession $session) => $session->isActive(now()->getTimestamp())))->toBeEmpty()
        ->and(Authenticator::query()->whereKey($link->getKey())->exists())->toBeFalse()
        ->and($fresh->remember_token)->not->toBe('old-remember-token');

    sendBackSession($elsewhere);
    test()->getJson('/user/sessions')->assertUnauthorized();
}

// Noting that the new password is established is bookkeeping. A failure
// there, the table not migrated yet under an action that never loads the
// keyring, or a statement that fails, mustn't keep anyone signed in.
it('signs out everywhere when noting the reset fails', function (string $fault, bool $ownAction) {
    $user = taylor();

    if ($ownAction) {
        Keyring::resetUserPasswordsUsing(ResetOnlySavingPassword::class);
    }

    Exceptions::fake();

    [$response, $elsewhere, $link] = resetWhileSignedInElsewhere($user, fn () => match ($fault) {
        'missing' => changeSchema(fn () => Schema::drop('keyring_sign_in_changes')),
        'failing' => DB::connection()->beforeExecuting(function (string $query) {
            if (str_starts_with($query, 'update') && str_contains($query, 'keyring_sign_in_changes')) {
                throw new RuntimeException('The connection was lost.');
            }
        }),
    });

    $response->assertSessionHasNoErrors()->assertRedirect(route('login'));

    expect(Hash::check('a-brand-new-long-password-1', $user->fresh()->password))->toBeTrue();
    expectSignedOutEverywhere($user, $elsewhere, $link);
    $fault === 'failing'
        ? Exceptions::assertReported(fn (RuntimeException $e) => $e->getMessage() === 'The connection was lost.')
        : Exceptions::assertReported(fn (QueryException $e) => str_contains($e->getMessage(), 'keyring_sign_in_changes'));
})->with([
    'with the table missing' => ['missing', true],
    'with the update failing' => ['failing', false],
    'with the update failing, under an action of the app\'s own' => ['failing', true],
]);

it('signs out everywhere when something after the save fails, and throws the first failure', function () {
    $user = taylor();
    Exceptions::fake();

    [$response, $elsewhere, $link] = resetWhileSignedInElsewhere($user, fn () => DB::connection()->beforeExecuting(function (string $query) {
        if (str_contains($query, 'keyring_pending_changes') && ! str_starts_with($query, 'select')) {
            throw new RuntimeException('Cancelling the email changes failed.');
        }

        if (str_starts_with($query, 'delete') && str_contains($query, 'password_reset_tokens')) {
            throw new RuntimeException('Forgetting the reset links failed.');
        }
    }));

    $response->assertInternalServerError();

    expect($response->exception->getMessage())->toBe('Cancelling the email changes failed.')
        ->and(Hash::check('a-brand-new-long-password-1', $user->fresh()->password))->toBeTrue();
    expectSignedOutEverywhere($user, $elsewhere, $link);
    Exceptions::assertReported(fn (RuntimeException $e) => $e->getMessage() === 'Forgetting the reset links failed.');
});

function expectStillSignedInElsewhere(User $user, array $elsewhere, Authenticator $link): void
{
    expect(Hash::check('password', $user->fresh()->password))->toBeTrue()
        ->and(Authenticator::query()->whereKey($link->getKey())->exists())->toBeTrue()
        ->and($user->fresh()->remember_token)->toBe('old-remember-token');

    sendBackSession($elsewhere);
    test()->getJson('/user/sessions')->assertOk();
}

it('signs nobody out when the action refuses the new password', function () {
    $user = taylor();

    [$response, $elsewhere, $link] = resetWhileSignedInElsewhere($user, password: 'short');

    $response->assertSessionHasErrors('password');
    expectStillSignedInElsewhere($user, $elsewhere, $link);
});

// The stored password can't be read to tell, and the action never got as
// far as returning: it has usually saved nothing, so nobody is signed out.
it('signs nobody out when the action throws and the stored password can\'t be read', function () {
    $user = taylor();
    $failing = new ArrayObject(['on' => false]);
    app()->instance(ResetsUserPasswords::class, new class($failing) implements ResetsUserPasswords
    {
        public function __construct(private ArrayObject $failing) {}

        public function reset(Authenticatable&Model $user, array $input): void
        {
            $this->failing['on'] = true;

            throw new RuntimeException('The action failed.');
        }
    });

    [$response, $elsewhere, $link] = resetWhileSignedInElsewhere($user, fn () => DB::connection()->beforeExecuting(function (string $query) use ($failing) {
        if ($failing['on'] && str_starts_with($query, 'select') && str_contains($query, '"users"')) {
            throw new RuntimeException('The connection was lost.');
        }
    }));

    expect($response->exception?->getMessage())->toBe('The action failed.');
    $failing['on'] = false;
    expectStillSignedInElsewhere($user, $elsewhere, $link);
});
