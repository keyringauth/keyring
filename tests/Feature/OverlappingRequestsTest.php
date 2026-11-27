<?php

declare(strict_types=1);

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use Keyring\Http\Middleware\SkipReplacedSessionCookie;
use Keyring\Http\Middleware\SkipReplacedSessionSave;
use Keyring\Models\Authenticator;
use Keyring\Testing\VirtualAuthenticator;
use Symfony\Component\HttpFoundation\Cookie as SymfonyCookie;

/*
 * A browser sends requests together, and a request that started with the
 * session as it was can finish after one that signed in and gave the
 * session a new ID. The login page asks for its passkey options as it
 * loads, so the options can land after a password sign in that was quick.
 * Laravel saves the session at the end of every request and sends its
 * cookie again, so that late answer would put back the session from before
 * the sign in.
 *
 * Each request here runs as if in a process of its own: a session store,
 * guard and cookie queue of its own, and the session kept where the driver
 * keeps it, as an app's are. The browser keeps the cookies each answer
 * sets, in the order the answers arrive.
 */

beforeEach(function () {
    Route::middleware(['web', 'auth'])->get('/home', fn () => 'home');
    Route::middleware(['web', 'auth', 'keyring:aal2'])->get('/billing', fn () => 'billing');

    $this->user = taylor();
    $this->jar = [];
});

afterEach(function () {
    if (isset($this->files)) {
        File::deleteDirectory($this->files);
    }
});

dataset('session drivers', [
    'database' => function () {
        Schema::create('sessions', function (Blueprint $table) {
            $table->string('id')->primary();
            $table->foreignId('user_id')->nullable()->index();
            $table->string('ip_address', 45)->nullable();
            $table->text('user_agent')->nullable();
            $table->longText('payload');
            $table->integer('last_activity')->index();
        });

        config(['session.driver' => 'database']);

        return 'database';
    },
    'file' => function () {
        test()->files = sys_get_temp_dir().'/keyring-sessions-'.bin2hex(random_bytes(6));
        File::ensureDirectoryExists(test()->files);

        config(['session.driver' => 'file', 'session.files' => test()->files]);

        return 'file';
    },
]);

/**
 * Start a request with nothing left over from the last one, as a new PHP
 * process would.
 */
function asNewProcess(): void
{
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    Auth::forgetGuards();
    Cookie::flushQueuedCookies();
}

/**
 * Send a request with the cookies the browser holds.
 *
 * @param  array<string, string>  $jar
 */
function fromBrowser(array $jar, string $method, string $uri, array $data = []): TestResponse
{
    asNewProcess();

    return test()->withOnlyCookies($jar)->withCredentials()->json($method, $uri, $data);
}

/**
 * The browser's cookies once this answer has arrived.
 *
 * @param  array<string, string>  $jar
 * @return array<string, string>
 */
function arrived(array $jar, TestResponse $response): array
{
    foreach ($response->headers->getCookies() as $cookie) {
        $name = $cookie->getName();

        if ($cookie->isCleared()) {
            unset($jar[$name]);
        } else {
            $jar[$name] = $response->getCookie($name)->getValue();
        }
    }

    return $jar;
}

/**
 * Run a request in the middle of another one, with a session, guard and
 * request of its own, and give the first back what it had.
 */
function meanwhile(Closure $request): TestResponse
{
    $manager = app('session');
    $store = $manager->driver();
    $current = app('request');
    $queued = Cookie::getQueuedCookies();

    try {
        return $request();
    } finally {
        (fn () => $this->drivers = [$this->getDefaultDriver() => $store])->call($manager);
        app()->instance('session.store', $store);
        app()->instance('request', $current);
        Facade::clearResolvedInstance('request');
        Auth::forgetGuards();
        Cookie::flushQueuedCookies();
        array_map(fn (SymfonyCookie $cookie) => Cookie::queue($cookie), $queued);
    }
}

function sessionCookie(): string
{
    return config('session.cookie');
}

/**
 * Whether a session with this ID is kept on the server.
 */
function sessionKept(string $id): bool
{
    return app('session')->driver()->getHandler()->read($id) !== '';
}

/**
 * The browser opens the login page, which gives it a guest session.
 */
function openLoginPage(): void
{
    test()->jar = arrived(test()->jar, fromBrowser(test()->jar, 'GET', '/login')->assertOk());

    expect(test()->jar)->toHaveKey(sessionCookie());
}

describe('the passkey options and a password sign in sent together', function () {
    it('keeps the sign in when the options arrive after it', function () {
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        // The options left first, but the sign in took the session lock
        // first, or was simply quicker.
        $signIn = fromBrowser($this->jar, 'POST', '/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk();
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk();

        $this->jar = arrived($this->jar, $signIn);
        expect($this->jar[sessionCookie()])->not->toBe($guest);
        $this->jar = arrived($this->jar, $options);

        expect($this->jar[sessionCookie()])->not->toBe($guest)
            ->and(sessionKept($guest))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('keeps the sign in when the options started before it and finished after', function () {
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        // The lock would make the sign in wait for the options. Without
        // it, the two run at once: the options read the guest session,
        // the sign in finishes, and only then do the options save theirs.
        $route = Route::getRoutes()->getByName('keyring.login.options')->block(null, null);
        $route->action['middleware'][] = function ($request, $next) {
            $response = $next($request);

            test()->signIn = meanwhile(fn () => fromBrowser(test()->jar, 'POST', '/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk());

            return $response;
        };

        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk();

        $this->jar = arrived($this->jar, $this->signIn);
        $this->jar = arrived($this->jar, $options);

        expect($this->jar[sessionCookie()])->not->toBe($guest)
            ->and(sessionKept($guest))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('keeps the sign in waiting for its second factor', function () {
        Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        $signIn = fromBrowser($this->jar, 'POST', '/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertStatus(202);
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk();

        $this->jar = arrived($this->jar, $signIn);
        $this->jar = arrived($this->jar, $options);

        expect($this->jar[sessionCookie()])->not->toBe($guest);
        fromBrowser($this->jar, 'GET', '/login/challenge')->assertOk()->assertJsonPath('page', 'challenge');
    })->with('session drivers');
});

describe('other requests that overlap a new session ID', function () {
    it('keeps the sign in when a second answer to the challenge arrives after the first', function () {
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertStatus(202));
        $pending = $this->jar[sessionCookie()];

        // Pressed twice: the first answer signs in, the second finds
        // nothing waiting for it.
        $first = fromBrowser($this->jar, 'POST', '/login/challenge/totp', ['code' => totpCode($totp->secret)])->assertOk();
        $second = fromBrowser($this->jar, 'POST', '/login/challenge/totp', ['code' => totpCode($totp->secret)])->assertStatus(422);

        $this->jar = arrived(arrived($this->jar, $first), $second);

        expect($this->jar[sessionCookie()])->not->toBe($pending)
            ->and(sessionKept($pending))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('keeps a step-up when the confirm page loads after it', function () {
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk());
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
        $before = $this->jar[sessionCookie()];

        // A password alone isn't enough for this page, and the step-up
        // that is gives the session a new ID.
        fromBrowser($this->jar, 'GET', '/billing')->assertStatus(423);
        $stepUp = fromBrowser($this->jar, 'POST', '/confirm/totp', ['code' => totpCode($totp->secret)])->assertOk();
        $page = fromBrowser($this->jar, 'GET', '/confirm');

        $this->jar = arrived(arrived($this->jar, $stepUp), $page);

        expect($this->jar[sessionCookie()])->not->toBe($before)
            ->and(sessionKept($before))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/billing')->assertOk();
    })->with('session drivers');

    it('still signs in a browser that never got the new cookie', function () {
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        // The answer to the first sign in was lost on the way.
        fromBrowser($this->jar, 'POST', '/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk();
        $again = fromBrowser($this->jar, 'POST', '/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk();

        $this->jar = arrived($this->jar, $again);

        expect($this->jar[sessionCookie()])->not->toBe($guest);
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');
});

it('keeps the challenge the options issue, for the passkey sign in after them', function () {
    $key = new VirtualAuthenticator;
    $row = passkeyRow($this->user, $key);
    Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create(['credential_id' => $row['credential_id'], 'public_key' => $row['credential']]);
    openLoginPage();

    $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookie(sessionCookie());
    $this->jar = arrived($this->jar, $options);

    $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login/passkey', ['credential' => $key->assert($options->json('options'))])->assertOk());
    fromBrowser($this->jar, 'GET', '/home')->assertOk();
})->with('session drivers');

it('saves the session as usual for the next request the same process serves', function () {
    openLoginPage();
    $guest = $this->jar[sessionCookie()];
    $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk());

    fromBrowser([sessionCookie() => $guest], 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie());

    // Under Octane, say: the same session store, and nothing forgotten.
    Auth::forgetGuards();
    $this->withOnlyCookies($this->jar)->withCredentials()->getJson('/user/sessions')->assertOk()->assertCookie(sessionCookie(), $this->jar[sessionCookie()]);
    expect(sessionKept($this->jar[sessionCookie()]))->toBeTrue();
})->with('session drivers');

it('takes the session lock for the passkey options, as for signing in', function () {
    expect(Route::getRoutes()->getByName('keyring.login.options')->locksFor())->toBe(10)
        ->and(Route::getRoutes()->getByName('login.store')->locksFor())->toBe(10);
});

it('looks for a replaced session straight inside the session middleware, and for its cookie straight outside it', function () {
    foreach (Route::getRoutes()->getRoutes() as $route) {
        if (! str_starts_with((string) $route->getName(), 'keyring.') && ! in_array($route->getName(), ['login', 'login.store', 'logout'], true)) {
            continue;
        }

        $middleware = array_map(fn ($name) => is_string($name) ? explode(':', $name)[0] : $name, app('router')->gatherRouteMiddleware($route));
        $session = array_search(StartSession::class, $middleware, true);

        expect(array_search(SkipReplacedSessionCookie::class, $middleware, true))->toBe($session - 1, (string) $route->getName())
            ->and(array_search(SkipReplacedSessionSave::class, $middleware, true))->toBe($session + 1, (string) $route->getName());
    }
});

it('covers a route of the app\'s own that lists the two middleware after the session middleware', function () {
    Route::middleware(['web', 'auth', SkipReplacedSessionCookie::class, SkipReplacedSessionSave::class])->get('/polled', fn () => 'polled');

    openLoginPage();
    $guest = $this->jar[sessionCookie()];

    $signIn = fromBrowser($this->jar, 'POST', '/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk();
    $poll = fromBrowser($this->jar, 'GET', '/polled')->assertUnauthorized()->assertCookieMissing(sessionCookie());

    $this->jar = arrived(arrived($this->jar, $signIn), $poll);

    expect(sessionKept($guest))->toBeFalse();
    fromBrowser($this->jar, 'GET', '/polled')->assertOk();
})->with('session drivers');
