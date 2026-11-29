<?php

declare(strict_types=1);

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Routing\Middleware\ThrottleRequests;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use Keyring\Contracts\SessionRegistry;
use Keyring\Http\Middleware\AuthenticateSession;
use Keyring\Http\Middleware\RequireFreshVerification;
use Keyring\Http\Middleware\ThrottleForms;
use Keyring\Sessions\Sessions;
use Keyring\Support\TooManyAttempts;
use Keyring\Tests\TestCase;

// The form limiters keyed on the user count a request only once Keyring has
// accepted its session and the route's other checks have let it through.
// Laravel's throttle middleware is sorted ahead of those, where the guard
// still takes a "remember me" cookie of a session the owner ended at its
// word, so requests that are then signed out could keep the owner's own
// changes answering 429.
beforeEach(function () {
    Notification::fake();
    $this->freezeSecond();
    $this->user = taylor();
});

/** A browser signs in with "remember me": the long-lived cookies it's left with. */
function rememberedCookies(): array
{
    test()->flushSession();

    return keptCookies(browser(agent: CHROME)->post('/login', ['email' => 'taylor@example.com', 'password' => 'password', 'remember' => true])->assertRedirect());
}

/** The owner signs in afresh in another browser: that session's data. */
function ownersSession(): array
{
    test()->flushSession();
    browser(agent: FIREFOX)->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertRedirect();
    test()->assertAuthenticated();

    return session()->all();
}

/** A request in the owner's session. */
function asOwner(array $session): TestCase
{
    session()->flush();
    session()->replace($session);

    return browser([], FIREFOX);
}

/** The owner ends the remembered browser's session from the sessions list: the owner's session after. */
function endOtherSession(array $owner, string $record): array
{
    $other = collect(asOwner($owner)->getJson('/user/sessions')->assertOk()->json('sessions'))->firstWhere('current', false);
    asOwner($owner)->deleteJson('/user/sessions/'.$other['id'])->assertOk();

    expect(app(SessionRegistry::class)->find($record)->revokedAt)->not->toBeNull();

    return session()->all();
}

/** The cookies of a session the owner has ended, and the owner's own session. */
function endedCookiesAndOwner(): array
{
    $cookies = rememberedCookies();
    $record = session(Sessions::KEY);

    return [$cookies, endOtherSession(ownersSession(), $record)];
}

function passwordChange(): array
{
    return ['current_password' => 'password', 'password' => 'a much longer passphrase 1!', 'password_confirmation' => 'a much longer passphrase 1!'];
}

it('runs after the session middleware and the route\'s own checks', function () {
    $sorted = array_map(
        fn ($middleware) => is_string($middleware) ? $middleware : $middleware::class,
        app('router')->gatherRouteMiddleware(Route::getRoutes()->getByName('user-password.update')),
    );

    $at = fn (string $class) => collect($sorted)->search(fn (string $middleware) => str_starts_with($middleware, $class));

    expect($at(ThrottleForms::class))->toBeGreaterThan($at(AuthenticateSession::class))
        ->and($at(ThrottleForms::class))->toBeGreaterThan($at(RequireFreshVerification::class))
        ->and($sorted)->not->toContain(ThrottleRequests::class.':keyring-session-changes');
});

it('doesn\'t let the cookies of an ended session use up the owner\'s password changes', function () {
    [$cookies, $owner] = endedCookiesAndOwner();

    // More than the thirty a minute all of the user's sessions share.
    foreach (range(1, 31) as $ignored) {
        test()->flushSession();
        browser($cookies, CHROME)->putJson(route('user-password.update'), passwordChange())->assertUnauthorized();
        test()->assertGuest();
    }

    expect(Hash::check('password', $this->user->fresh()->password))->toBeTrue();

    asOwner($owner)->putJson(route('user-password.update'), passwordChange())->assertOk();
});

it('doesn\'t let the cookies of an ended session use up the owner\'s forms', function (string $method, Closure $uri) {
    [$cookies, $owner] = endedCookiesAndOwner();

    foreach (range(1, 7) as $ignored) {
        test()->flushSession();
        browser($cookies, CHROME)->json($method, $uri(), ['email' => 'taylor@example.com']);
    }

    asOwner($owner)->postJson(route('keyring.email.store'), ['email' => 'new@example.com'])->assertOk();
})->with([
    'a reset request' => ['POST', fn () => route('password.email')],
    'an email change confirmation' => ['POST', fn () => route('keyring.email.confirm.store', 1)],
    'a "this wasn\'t me" report' => ['POST', fn () => route('keyring.devices.report.store', 1)],
    'an email change' => ['POST', fn () => route('keyring.email.store')],
]);

it('doesn\'t count requests from a session the step-up check refuses against the owner', function () {
    // Someone else signed in a while ago, so a change needs them to verify again.
    $other = ownersSession();
    $this->travel(16)->minutes();
    $owner = ownersSession();

    foreach (range(1, 7) as $ignored) {
        expect(asOwner($other)->postJson(route('keyring.email.store'), ['email' => 'theirs@example.com'])->status())->not->toBe(429);
    }

    asOwner($owner)->postJson(route('keyring.email.store'), ['email' => 'new@example.com'])->assertOk();
});

it('answers a request past the limit as Laravel\'s throttle middleware does', function () {
    config(['keyring.limits.notices' => 100]);
    $owner = ownersSession();

    foreach (range(1, 6) as $ignored) {
        asOwner($owner)->postJson(route('keyring.email.store'), ['email' => 'new@example.com'])->assertOk();
    }

    asOwner($owner)->postJson(route('keyring.email.store'), ['email' => 'new@example.com'])
        ->assertTooManyRequests()
        ->assertHeader('Retry-After', '60')
        ->assertHeader('X-RateLimit-Limit', '6')
        ->assertHeader('X-RateLimit-Remaining', '0');
});

it('counts a signed-in user by model as well as ID', function () {
    $this->actingAs($this->user);

    expect(RateLimiter::limiter('keyring')(request())->key)->toBe('user:'.$this->user->getMorphClass().':'.$this->user->getKey());

    auth()->logout();

    expect(RateLimiter::limiter('keyring')(Request::create('/', server: ['REMOTE_ADDR' => '203.0.113.9']))->key)->toBe('203.0.113.9');
});

it('uses a limiter the app defined in its place', function () {
    RateLimiter::for('keyring', fn (Request $request) => Limit::perMinute(2)->by('everyone')->response(new TooManyAttempts('keyring')));

    test()->postJson(route('password.email'), ['email' => 'taylor@example.com'])->assertOk();
    test()->postJson(route('password.email'), ['email' => 'taylor@example.com'])->assertOk();
    test()->postJson(route('password.email'), ['email' => 'taylor@example.com'])->assertTooManyRequests();
});

it('counts requests on an ended session apart from the owner\'s, where the app took the session middleware off', function () {
    rememberedCookies();
    [$ended, $record] = [session()->all(), session(Sessions::KEY)];
    $owner = endOtherSession(ownersSession(), $record);

    // What "sessions.middleware" => false leaves the web group with.
    app('router')->removeMiddlewareFromGroup('web', AuthenticateSession::class);

    foreach (range(1, 6) as $ignored) {
        asOwner($ended)->putJson(route('user-password.update'), [])->assertUnprocessable();
    }

    asOwner($ended)->putJson(route('user-password.update'), [])->assertTooManyRequests();
    asOwner($owner)->putJson(route('user-password.update'), passwordChange())->assertOk();
});
