<?php

declare(strict_types=1);

use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Foundation\Http\Middleware\HandlePrecognitiveRequests;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Http\Request;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Keyring\Contracts\SessionRegistry;
use Keyring\Facades\Keyring;
use Keyring\Factors\EmailCode;
use Keyring\Features;
use Keyring\Models\Authenticator;
use Keyring\Models\SecurityEvent;
use Keyring\Notifications\VerificationCode;
use Keyring\Sessions\BearerTokens;
use Keyring\Sessions\Sessions;
use Keyring\Support\KeyedHash;
use Keyring\Tests\Fixtures\User;

beforeEach(function () {
    Route::middleware(['web', 'auth'])->get('/home', fn () => ['user' => Auth::id()]);
    Route::middleware(['web'])->post('/notes', fn () => ['saved' => true]);

    $this->user = taylor();
});

/**
 * A request from a client that keeps no cookies and sends its token, or
 * asks for one. Each runs as if in a process of its own.
 *
 * @param  array<string, string>  $cookies
 */
function bearer(?string $token = null, array $cookies = []): mixed
{
    test()->flushSession();
    test()->flushHeaders();

    return browser($cookies)->withHeaders(array_filter([
        'Keyring-Session' => 'bearer',
        'Authorization' => $token === null ? null : 'Bearer '.$token,
    ]));
}

/**
 * Have the web group check CSRF as it does outside the tests, and with
 * origin-only checks if asked.
 */
function checkForgery(bool $originOnly = false): void
{
    app()->bind(PreventRequestForgery::class, fn ($app) => new class($app, $app['encrypter']) extends PreventRequestForgery
    {
        protected function runningUnitTests()
        {
            return false;
        }
    });

    PreventRequestForgery::useOriginOnly($originOnly);
}

/**
 * The session cookie of a browser that signed in as this user.
 */
function cookieSignIn(string $email = 'taylor@example.com'): string
{
    test()->flushSession();
    test()->flushHeaders();

    $cookie = browser()->withHeader('Sec-Fetch-Site', 'same-origin')
        ->postJson('/login', ['email' => $email, 'password' => 'password'])->assertOk()
        ->getCookie(config('session.cookie'))->getValue();

    test()->flushSession();
    test()->flushHeaders();

    return $cookie;
}

// Authorization headers that hold no token of the app's: another
// package's, a gateway's, or one made to look like the app's.
dataset('foreign tokens', [
    'garbage' => 'not-a-token',
    'a Sanctum token' => '1|'.str_repeat('a', 40),
    'a JWT' => 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl',
    'something else the app encrypted' => fn () => encrypt(Str::random(40)),
    'a session ID the app encrypted without the keyed hash' => fn () => Crypt::encryptString('keyring-bearer|'.Str::random(40)),
    'a session ID with a forged hash' => fn () => Crypt::encryptString(str_repeat('0', 64).'|'.Str::random(40)),
]);

/**
 * The token a response gave the client.
 */
function tokenFrom(TestResponse $response): string
{
    $token = $response->headers->get(BearerTokens::HEADER);

    expect($token)->toBeString()->not->toBeEmpty();

    return $token;
}

/**
 * Sign in with the password over bearer: the token the sign in gave.
 */
function bearerSignIn(): string
{
    $guest = tokenFrom(bearer()->getJson('/login'));

    return tokenFrom(bearer($guest)->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk());
}

it('gives a client that asks a token, and no session cookies', function () {
    $response = bearer()->getJson('/login')->assertOk();

    expect(tokenFrom($response))->not->toContain('|')
        ->and($response->headers->get('Cache-Control'))->toContain('no-store')
        ->and($response->getCookie(config('session.cookie')))->toBeNull()
        ->and($response->getCookie('XSRF-TOKEN'))->toBeNull();
});

it('gives no token while the session keeps its ID', function () {
    $token = tokenFrom(bearer()->getJson('/login'));

    bearer($token)->getJson('/login')->assertOk()->assertHeaderMissing(BearerTokens::HEADER);
});

it('signs the client in with the token a sign in gives', function () {
    $guest = tokenFrom(bearer()->getJson('/login'));
    $token = tokenFrom(bearer($guest)->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk());

    expect($token)->not->toBe($guest);

    bearer($token)->getJson('/home')->assertOk()->assertJson(['user' => $this->user->id]);
    bearer($guest)->getJson('/home')->assertUnauthorized();
});

it('lists a bearer session with the others', function () {
    bearerSignIn();

    expect(app(SessionRegistry::class)->forUser($this->user))->toHaveCount(1);
});

it('never reads the token from the query string', function () {
    $token = bearerSignIn();

    bearer()->getJson('/home?token='.urlencode($token).'&access_token='.urlencode($token))->assertUnauthorized();
});

it('starts a new session for a token that is not the app\'s', function (string $token) {
    $response = bearer($token)->getJson('/home')->assertUnauthorized();

    expect(tokenFrom($response))->not->toBe($token);
})->with([
    'garbage' => 'not-a-token',
    'something else the app encrypted' => fn () => encrypt(Str::random(40)),
    'a token for no session ID' => fn () => Crypt::encryptString(KeyedHash::make(KeyedHash::BEARER_TOKENS, 'short').'|short'),
    'a session ID the app encrypted without the keyed hash' => fn () => Crypt::encryptString('keyring-bearer|'.Str::random(40)),
    'a session ID with another key\'s hash' => fn () => Crypt::encryptString(KeyedHash::make(KeyedHash::SESSION_HANDLES, $id = Str::random(40)).'|'.$id),
]);

it('prefers the token to a session cookie sent alongside', function () {
    $token = bearerSignIn();

    // A cookie session signed in as someone else.
    $other = User::create(['name' => 'Other', 'email' => 'other@example.com', 'password' => 'password', 'email_verified_at' => now()]);
    test()->flushSession();
    test()->flushHeaders();
    $cookie = browser()->postJson('/login', ['email' => 'other@example.com', 'password' => 'password'])->assertOk()
        ->getCookie(config('session.cookie'))->getValue();

    bearer($token, [config('session.cookie') => $cookie])->getJson('/home')->assertOk()->assertJson(['user' => $this->user->id]);
    bearer(null, [config('session.cookie') => $cookie])->getJson('/home')->assertUnauthorized();

    // Asking for a token, with one that isn't the app's: a new session of
    // its own, never the cookie's.
    $response = bearer('1|'.str_repeat('a', 40), [config('session.cookie') => $cookie])->getJson('/home')->assertUnauthorized();

    expect(tokenFrom($response))->toBeString()
        ->and($response->getCookie(config('session.cookie')))->toBeNull();
});

it('leaves a request whose Authorization header holds no token of the app\'s as a cookie request', function (string $token) {
    $cookie = cookieSignIn();

    $response = browser([config('session.cookie') => $cookie])->withHeader('Authorization', 'Bearer '.$token)
        ->getJson('/home')
        ->assertOk()
        ->assertJson(['user' => $this->user->id])
        ->assertHeaderMissing(BearerTokens::HEADER);

    expect($response->getCookie(config('session.cookie'))?->getValue())->toBe($cookie)
        ->and($response->getCookie('XSRF-TOKEN'))->not->toBeNull();
})->with('foreign tokens');

it('checks the CSRF token of a request whose Authorization header holds no token of the app\'s', function (string $token) {
    $cookie = cookieSignIn();
    checkForgery();

    browser([config('session.cookie') => $cookie])->withHeader('Authorization', 'Bearer '.$token)
        ->postJson('/notes')
        ->assertStatus(419);
})->with('foreign tokens');

it('signs out a token whose session ended, whatever cookie comes with it', function () {
    $token = bearerSignIn();
    User::create(['name' => 'Other', 'email' => 'other@example.com', 'password' => 'password', 'email_verified_at' => now()]);
    $cookie = cookieSignIn('other@example.com');

    app(Sessions::class)->signOutEverywhere($this->user);

    // Not asking for a token: only the ended one, and the other's cookie.
    $response = browser([config('session.cookie') => $cookie])->withHeader('Authorization', 'Bearer '.$token)
        ->getJson('/user/sessions')
        ->assertUnauthorized()
        ->assertJsonPath('status', 'signed-out');

    expect(tokenFrom($response))->not->toBe($token)
        ->and($response->getCookie(config('session.cookie')))->toBeNull();

    // The other's cookie session carries on.
    test()->flushSession();
    test()->flushHeaders();
    browser([config('session.cookie') => $cookie])->getJson('/home')->assertOk()->assertJson(['user' => User::query()->where('email', 'other@example.com')->value('id')]);
});

it('lets bearer requests through origin-only CSRF checks', function () {
    checkForgery(originOnly: true);

    // Asking for a token, then signing in with it, then with the token.
    $token = bearerSignIn();

    bearer($token)->postJson('/notes')->assertOk();
    bearer($token)->withHeader('Sec-Fetch-Site', 'cross-site')->postJson('/notes')->assertOk();
    bearer()->postJson('/notes')->assertOk();
});

it('still refuses cookie requests under origin-only CSRF checks', function () {
    $cookie = cookieSignIn();
    checkForgery(originOnly: true);

    browser([config('session.cookie') => $cookie])->postJson('/notes')->assertForbidden();
    $this->flushHeaders();
    browser([config('session.cookie') => $cookie])->withHeader('Sec-Fetch-Site', 'cross-site')->postJson('/notes')->assertForbidden();
    $this->flushHeaders();
    browser([config('session.cookie') => $cookie])->withHeader('Sec-Fetch-Site', 'same-origin')->postJson('/notes')->assertOk();
});

it('refuses a forged or foreign bearer token sent with a session cookie under origin-only CSRF checks', function (string $token) {
    $cookie = cookieSignIn();
    checkForgery(originOnly: true);

    browser([config('session.cookie') => $cookie])->withHeader('Authorization', 'Bearer '.$token)
        ->postJson('/notes')
        ->assertForbidden();
    $this->flushHeaders();
    browser([config('session.cookie') => $cookie])->withHeaders(['Authorization' => 'Bearer '.$token, 'Sec-Fetch-Site' => 'cross-site'])
        ->postJson('/notes')
        ->assertForbidden();
})->with('foreign tokens');

it('needs no CSRF token over bearer', function () {
    checkForgery();

    $token = tokenFrom(bearer()->getJson('/login'));

    bearer($token)->postJson('/notes')->assertOk();
    $this->flushHeaders();
    browser()->postJson('/notes')->assertStatus(419);
});

it('ends the token when the client signs out', function () {
    $token = bearerSignIn();

    $response = bearer($token)->postJson('/logout')->assertSuccessful();

    expect(tokenFrom($response))->not->toBe($token);
    bearer($token)->getJson('/home')->assertUnauthorized();
});

it('ends the token when the user signs out everywhere', function () {
    $token = bearerSignIn();

    app(Sessions::class)->signOutEverywhere($this->user);

    bearer($token)->getJson('/home')->assertUnauthorized();
});

it('refuses to impersonate over bearer', function () {
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    $user = User::create(['name' => 'User', 'email' => 'user@example.com', 'password' => 'password', 'email_verified_at' => now()]);
    Keyring::allowImpersonationWhen(fn () => true);

    $guest = tokenFrom(bearer()->getJson('/login'));
    $challenged = bearer($guest)->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertAccepted();
    $challenge = $challenged->headers->get(BearerTokens::HEADER) ?? $guest;
    $token = tokenFrom(bearer($challenge)->postJson(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertOk());

    bearer($token)->postJson('/impersonate/'.$user->id)
        ->assertForbidden()
        ->assertJson(['status' => 'impersonation-refused']);

    expect(SecurityEvent::query()->where('type', 'impersonation_refused')->sole()->meta['reason'])->toBe('bearer');
});

it('refuses to impersonate over bearer before asking for a step-up, which a cookie session is still asked for first', function () {
    $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    $user = User::create(['name' => 'User', 'email' => 'user@example.com', 'password' => 'password', 'email_verified_at' => now()]);
    Keyring::allowImpersonationWhen(fn () => true);

    $guest = tokenFrom(bearer()->getJson('/login'));
    $challenged = bearer($guest)->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertAccepted();
    $challenge = $challenged->headers->get(BearerTokens::HEADER) ?? $guest;
    $token = tokenFrom(bearer($challenge)->postJson(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertOk());

    test()->flushSession();
    test()->flushHeaders();
    $cookie = browser()->withHeader('Sec-Fetch-Site', 'same-origin')->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertAccepted();
    $cookies = [config('session.cookie') => $cookie->getCookie(config('session.cookie'))->getValue()];
    $cookie = browser($cookies)->withHeader('Sec-Fetch-Site', 'same-origin')->postJson(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret, 1)])->assertOk();
    $cookies = [config('session.cookie') => $cookie->getCookie(config('session.cookie'))->getValue()];

    // Neither proved anything in the last 15 minutes.
    $this->travel(16)->minutes();

    test()->flushSession();
    test()->flushHeaders();
    browser($cookies)->withHeader('Sec-Fetch-Site', 'same-origin')->postJson('/impersonate/'.$user->id)
        ->assertStatus(423)
        ->assertJson(['page' => 'confirm']);

    bearer($token)->postJson('/impersonate/'.$user->id)
        ->assertForbidden()
        ->assertExactJson(['status' => 'impersonation-refused', 'message' => __('keyring::status.impersonation-refused')]);

    expect(SecurityEvent::query()->where('type', 'impersonation_refused')->sole()->meta['reason'])->toBe('bearer');
});

it('refuses to impersonate over bearer before asking for a second factor to be added', function () {
    $user = User::create(['name' => 'User', 'email' => 'user@example.com', 'password' => 'password', 'email_verified_at' => now()]);
    Keyring::allowImpersonationWhen(fn () => true);

    bearer(bearerSignIn())->postJson('/impersonate/'.$user->id)
        ->assertForbidden()
        ->assertJson(['status' => 'impersonation-refused']);

    expect(SecurityEvent::query()->where('type', 'impersonation_refused')->sole()->meta['reason'])->toBe('bearer');
});

it('refuses the cookie session driver', function () {
    config(['session.driver' => 'cookie']);

    $this->withoutExceptionHandling()->withHeader('Keyring-Session', 'bearer')->getJson('/login');
})->throws(LogicException::class, 'server');

it('refuses the cookie session driver for a token of the app\'s', function () {
    config(['session.driver' => 'cookie']);

    $this->withoutExceptionHandling()->withToken(app(BearerTokens::class)->issue(Str::random(40)))->getJson('/login');
})->throws(LogicException::class, 'server');

it('leaves a foreign token on the cookie session driver to the cookies', function (string $token) {
    config(['session.driver' => 'cookie']);

    $response = $this->withToken($token)->getJson('/login')->assertOk()->assertHeaderMissing(BearerTokens::HEADER);

    expect($response->getCookie(config('session.cookie')))->not->toBeNull();
})->with('foreign tokens');

it('leaves requests alone with the feature off', function () {
    withFeatures(array_values(array_diff(Features::all(), [Features::bearerTokens()])));

    $response = bearer()->getJson('/login')->assertOk()->assertHeaderMissing(BearerTokens::HEADER);

    expect($response->getCookie(config('session.cookie')))->not->toBeNull();
});

it('gives a new token when the session rotates, and ends the old one', function () {
    $token = bearerSignIn();

    $response = bearer($token)->putJson('/user/password', [
        'current_password' => 'password',
        'password' => 'a much longer passphrase',
        'password_confirmation' => 'a much longer passphrase',
    ])->assertOk();

    $rotated = tokenFrom($response);

    bearer($rotated)->getJson('/home')->assertOk()->assertJson(['user' => $this->user->id]);
    bearer($token)->getJson('/home')->assertUnauthorized();
});

it('sends no "remember me" cookies over bearer', function () {
    $guest = tokenFrom(bearer()->getJson('/login'));

    $response = bearer($guest)->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password', 'remember' => true])->assertOk();

    expect($response->getCookie(Auth::guard()->getRecallerName()))->toBeNull()
        ->and($response->getCookie(app(Sessions::class)->rememberCookie()))->toBeNull();
});

it('never signs a bearer request in with a "remember me" cookie', function () {
    $cookie = browser()->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password', 'remember' => true])->assertOk();
    $recaller = $cookie->getCookie(Auth::guard()->getRecallerName())->getValue();
    $remembered = $cookie->getCookie(app(Sessions::class)->rememberCookie())->getValue();

    bearer(null, [Auth::guard()->getRecallerName() => $recaller, app(Sessions::class)->rememberCookie() => $remembered])
        ->getJson('/home')
        ->assertUnauthorized();
});

it('keeps an old key\'s tokens working after APP_KEY rotates', function () {
    $token = bearerSignIn();

    config(['app.previous_keys' => [config('app.key')], 'app.key' => 'base64:'.base64_encode(random_bytes(32))]);
    app()->forgetInstance('encrypter');
    Crypt::clearResolvedInstance('encrypter');

    bearer($token)->getJson('/home')->assertOk();
});

it('never signs a bearer request in with a session cookie under another spelling of its name', function () {
    $session = config('session.cookie');
    $cookie = browser()->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk()
        ->getCookie($session)->getValue();
    $spellings = [str_replace('_', '%5F', $session), str_replace('_', '.', $session), rawurlencode($session).'%00'];

    foreach ($spellings as $name) {
        $response = bearer(null, [$name => $cookie])->getJson('/home')->assertUnauthorized();

        expect(app(BearerTokens::class)->sessionId(tokenFrom($response)))->not->toBe($cookie);
    }

    // With a token for another session, the token's session it is.
    $token = bearerSignIn();
    $other = User::create(['name' => 'Other', 'email' => 'other@example.com', 'password' => 'password', 'email_verified_at' => now()]);
    test()->flushSession();
    test()->flushHeaders();
    $others = browser()->postJson('/login', ['email' => 'other@example.com', 'password' => 'password'])->assertOk()
        ->getCookie($session)->getValue();

    foreach ($spellings as $name) {
        bearer($token, [$name => $others, $session => $others])->getJson('/home')->assertOk()->assertJson(['user' => $this->user->id]);
    }
});

it('never signs a bearer request in with another session guard\'s "remember me" cookie', function () {
    config(['auth.guards.admin' => ['driver' => 'session', 'provider' => 'users']]);
    Route::middleware(['web', 'auth:admin'])->get('/admin', fn () => ['user' => Auth::guard('admin')->id()]);
    Route::middleware(['web'])->post('/admin/login', function () {
        Auth::guard('admin')->login(User::query()->where('email', 'taylor@example.com')->sole(), remember: true);

        return ['signed-in' => true];
    });

    $name = Auth::guard('admin')->getRecallerName();
    $recaller = browser()->postJson('/admin/login')->assertOk()->getCookie($name)->getValue();

    // Over cookies it signs the request in, as Laravel's does.
    test()->flushSession();
    browser([$name => $recaller])->getJson('/admin')->assertOk()->assertJson(['user' => $this->user->id]);

    expect(app(BearerTokens::class)->cookies(app('session')->driver()))->toContain($name);

    bearer(null, [$name => $recaller])->getJson('/admin')->assertUnauthorized();
    bearer(tokenFrom(bearer()->getJson('/login')), [$name => $recaller])->getJson('/admin')->assertUnauthorized();
});

it('sends no other session guard\'s "remember me" cookie over bearer', function () {
    config(['auth.guards.admin' => ['driver' => 'session', 'provider' => 'users']]);
    Route::middleware(['web'])->post('/admin/login', function () {
        Auth::guard('admin')->login(User::query()->where('email', 'taylor@example.com')->sole(), remember: true);

        return ['signed-in' => true];
    });

    $response = bearer(tokenFrom(bearer()->getJson('/login')))->postJson('/admin/login')->assertOk();

    expect($response->getCookie(Auth::guard('admin')->getRecallerName()))->toBeNull();
});

it('takes the cookies off by the request it handles, not the container\'s', function () {
    config(['auth.guards.admin' => ['driver' => 'session', 'provider' => 'users']]);
    Route::middleware(['web'])->post('/admin/login', function () {
        Auth::guard('admin')->login(User::query()->where('email', 'taylor@example.com')->sole(), remember: true);

        // As a sub-request, or a request before under Octane, can leave
        // it: the container's request is a cookie one.
        app()->instance('request', Request::create('/elsewhere', 'POST'));

        return ['signed-in' => true];
    });

    $response = bearer(tokenFrom(bearer()->getJson('/login')))->postJson('/admin/login')->assertOk();

    expect($response->getCookie(Auth::guard('admin')->getRecallerName()))->toBeNull();
});

it('takes the cookies off by the container\'s request when not given one', function (bool $bearer) {
    config(['auth.guards.admin' => ['driver' => 'session', 'provider' => 'users']]);
    $name = Auth::guard('admin')->getRecallerName();
    $request = Request::create('/elsewhere', 'POST');
    $request->attributes->set(BearerTokens::ATTRIBUTE, $bearer);
    app()->instance('request', $request);
    $response = response('ok')->withCookie(cookie($name, 'recaller'));

    (fn () => $this->removeCookies($response))->call(app(StartSession::class));

    expect($response->headers->getCookies())->toHaveCount($bearer ? 0 : 1);
})->with(['a bearer request' => true, 'a cookie request' => false]);

it('skips a guard that can\'t be built when looking for "remember me" cookies', function () {
    config(['auth.guards.broken' => ['driver' => 'missing', 'provider' => 'users']]);

    expect(app(BearerTokens::class)->cookies(app('session')->driver()))->toContain(Auth::guard()->getRecallerName());

    bearer(bearerSignIn())->getJson('/home')->assertOk()->assertJson(['user' => $this->user->id]);
});

it('works with overlapping_requests off', function () {
    config(['keyring.sessions.overlapping_requests' => false]);
    app()->forgetInstance(StartSession::class);

    $guest = tokenFrom(bearer()->getJson('/login'));
    bearer($guest)->getJson('/login')->assertOk()->assertHeaderMissing(BearerTokens::HEADER);
    $token = tokenFrom(bearer($guest)->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk());

    bearer($token)->getJson('/home')->assertOk()->assertJson(['user' => $this->user->id]);
    bearer($guest)->getJson('/home')->assertUnauthorized();
});

it('takes the session lock on the token\'s session', function () {
    Route::middleware(['web'])->post('/blocking', fn () => ['ran' => true])->block(10, 1);
    $token = bearerSignIn();
    $lock = Cache::store(config('session.block_store'))->lock('session:'.app(BearerTokens::class)->sessionId($token), 10);

    expect($lock->get())->toBeTrue();

    // Another request holds the session, so this one waits, then gives up.
    $this->withoutExceptionHandling();
    expect(fn () => bearer($token)->postJson('/blocking'))->toThrow(LockTimeoutException::class);

    $this->withExceptionHandling();
    $lock->release();
    bearer($token)->postJson('/blocking')->assertOk()->assertJson(['ran' => true]);
});

// Laravel saves no session for a precognitive request, so its ID would
// name nothing.
it('gives no token for a precognitive request', function () {
    Route::middleware(['web', HandlePrecognitiveRequests::class])->post('/precognitive', fn () => ['ran' => true]);

    bearer()->withHeader('Precognition', 'true')->postJson('/precognitive')
        ->assertNoContent()
        ->assertHeader('Precognition', 'true')
        ->assertHeaderMissing(BearerTokens::HEADER);

    $token = tokenFrom(bearer()->getJson('/login'));
    bearer($token)->withHeader('Precognition', 'true')->postJson('/precognitive')->assertNoContent()->assertHeaderMissing(BearerTokens::HEADER);
});

it('signs in with an emailed code over bearer, giving a new token that is signed in', function () {
    Notification::fake();
    Keyring::factors([EmailCode::asSignIn()]);
    $this->user->forceFill(['password' => null])->saveQuietly();

    $guest = tokenFrom(bearer()->getJson('/login'));
    bearer($guest)->postJson(route('keyring.login.email.send'), ['email' => 'taylor@example.com'])->assertOk();

    $code = null;
    Notification::assertSentTo($this->user, VerificationCode::class, function (VerificationCode $notification) use (&$code) {
        $code = $notification->code;

        return true;
    });

    $signedIn = tokenFrom(bearer($guest)->postJson(route('keyring.login.email'), ['code' => $code])->assertOk()->assertJsonPath('status', 'authenticated'));

    expect($signedIn)->not->toBe($guest);
    bearer($signedIn)->getJson('/home')->assertOk()->assertJsonPath('user', $this->user->id);
    bearer($guest)->getJson('/home')->assertUnauthorized();
});
