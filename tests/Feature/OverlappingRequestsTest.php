<?php

declare(strict_types=1);

use Illuminate\Auth\Events\Login;
use Illuminate\Cache\Events\KeyWritten;
use Illuminate\Cache\Events\RetrievingKey;
use Illuminate\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Cookie\Middleware\AddQueuedCookiesToResponse;
use Illuminate\Cookie\Middleware\EncryptCookies;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Http\Request;
use Illuminate\Pipeline\Pipeline;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Illuminate\Session\CookieSessionHandler;
use Illuminate\Session\FileSessionHandler;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Session\SessionManager;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\URL;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Keyring\Concerns\SkipsReplacedSessions;
use Keyring\Contracts\SessionRegistry;
use Keyring\Enums\SessionEndReason;
use Keyring\Enums\Severity;
use Keyring\Events\RegisteredSessionEnded;
use Keyring\Events\SessionContested;
use Keyring\Events\SessionEnded;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\SingleSignOn;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Features;
use Keyring\Http\Middleware\AuthenticateSession;
use Keyring\Http\Middleware\StartSession as KeyringStartSession;
use Keyring\KeyringServiceProvider;
use Keyring\Models\Authenticator;
use Keyring\Models\PendingChange;
use Keyring\Models\SecurityEvent;
use Keyring\Risk\Action;
use Keyring\Risk\Assessment;
use Keyring\Risk\Checkpoint;
use Keyring\Risk\Finding;
use Keyring\Risk\Risk;
use Keyring\Risk\Signals\SessionFingerprintChanged;
use Keyring\Risk\Signals\Signal;
use Keyring\Sessions\BearerTokens;
use Keyring\Sessions\ReplacedSessions;
use Keyring\Sessions\Sessions;
use Keyring\Testing\FakeIdentityProvider;
use Keyring\Testing\VirtualAuthenticator;
use Keyring\Tests\Fixtures\User;
use Laravel\Sanctum\Http\Middleware\EnsureFrontendRequestsAreStateful;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\LogRecord;
use Symfony\Component\HttpFoundation\Cookie as SymfonyCookie;
use Symfony\Component\HttpFoundation\Response;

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
    // Laravel's CSRF check, which the rest of the suite skips: whether a
    // request still holds the session's token is part of what's tested.
    app()->bind(PreventRequestForgery::class, CheckedRequestForgery::class);

    overlappingRoutes();

    $this->user = taylor();
    $this->jar = [];
});

afterEach(function () {
    foreach (['files', 'cacheFiles'] as $directory) {
        if (property_exists($this, $directory) && $this->{$directory} !== null) {
            File::deleteDirectory($this->{$directory});
        }
    }

    if (property_exists($this, 'redis') && $this->redis !== null && ($keys = Redis::connection('limiter')->keys($this->redis.'*')) !== []) {
        Redis::connection('limiter')->del(...$keys);
    }
});

/**
 * The app's own pages these tests visit.
 */
function overlappingRoutes(): void
{
    Route::middleware(['web', 'auth'])->get('/home', fn () => 'home')->name('home');
    Route::middleware(['web', 'auth', 'keyring:aal2'])->get('/billing', fn () => 'billing');
    Route::middleware(['web', 'auth', 'keyring.fresh:15m'])->get('/danger', fn () => 'danger');
    Route::middleware('web')->get('/flashed', fn () => session('errors')?->has('email') ? 'errors' : 'none');
}

/**
 * Sign in with an identity provider too. Keyring only registers its routes
 * for one with a provider configured, and this one is added after the app
 * booted, which drops the app's own pages until they're added again.
 */
function withIdentityProvider(): FakeIdentityProvider
{
    Http::preventStrayRequests();
    Keyring::factors([Password::class, WebAuthn::passkeys(), Totp::class, RecoveryCodes::class, SingleSignOn::class]);

    $idp = new FakeIdentityProvider()->register('fake');
    reloadRoutes();
    overlappingRoutes();

    return $idp;
}

/**
 * The browser follows a link to the provider, such as "Sign in with Fake",
 * and signs in there: the callback URL the provider sends it back to.
 */
function throughProvider(FakeIdentityProvider $idp, string $uri): string
{
    $sent = fromBrowser(test()->jar, 'GET', $uri, json: false)->assertRedirect();
    test()->jar = arrived(test()->jar, $sent);

    return $idp->approve($sent->headers->get('Location'));
}

/**
 * Keep sessions where this driver keeps them. The database driver's table
 * is made with the test migrations: made here, on MySQL it would commit the
 * test's own transaction.
 */
function useSessionDriver(string $driver): string
{
    match ($driver) {
        'file' => File::ensureDirectoryExists(test()->files = sys_get_temp_dir().'/keyring-sessions-'.bin2hex(random_bytes(6))),
        // Kept in a cache store, under a prefix of the test's own.
        'redis' => config([
            'cache.stores.sessions' => ['driver' => 'redis', 'connection' => 'limiter', 'prefix' => useRedis()],
            'session.store' => 'sessions',
            'session.connection' => 'limiter',
        ]),
        default => null,
    };

    config(['session.driver' => $driver]);

    if ($driver === 'file') {
        config(['session.files' => test()->files]);
    }

    return $driver;
}

dataset('session drivers', [
    'database' => fn () => useSessionDriver('database'),
    'file' => fn () => useSessionDriver('file'),
    'cookie' => fn () => useSessionDriver('cookie'),
    'redis' => fn () => useSessionDriver('redis'),
]);

// The drivers that keep the session on the server, where a replaced one is
// destroyed and reads back empty.
dataset('server session drivers', [
    'database' => fn () => useSessionDriver('database'),
    'file' => fn () => useSessionDriver('file'),
    'redis' => fn () => useSessionDriver('redis'),
]);

/**
 * Start a request with nothing left over from the last one, as a new PHP
 * process would.
 */
function asNewProcess(): void
{
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    app()->forgetInstance('redirect');
    app()->forgetScopedInstances();
    Facade::clearResolvedInstance('redirect');
    Auth::forgetGuards();
    Cookie::flushQueuedCookies();
}

/**
 * What the container holds for this request alone: the redirector, which
 * holds the session, and the scoped services, some of which do too.
 *
 * @return array<string, mixed>
 */
function requestInstances(): array
{
    $container = app();
    $scoped = (fn () => $this->scopedInstances)->call($container);

    return array_filter(array_map(fn (string $abstract) => $container->resolved($abstract) && $container->bound($abstract) ? ((fn () => $this->instances[$abstract] ?? null)->call($container)) : null, array_combine([...$scoped, 'redirect'], [...$scoped, 'redirect'])));
}

/**
 * Send a request with the cookies the browser holds, as JSON unless it's a
 * form post.
 *
 * @param  array<string, string>  $jar
 */
function fromBrowser(array $jar, string $method, string $uri, array $data = [], bool $json = true, array $headers = []): TestResponse
{
    asNewProcess();

    // With the XSRF token the browser holds, as Axios and Keyring's own
    // json() send it.
    $client = test()->withOnlyCookies($jar)->withCredentials()
        ->withHeaders([...(isset($jar['XSRF-TOKEN']) ? ['X-CSRF-TOKEN' => $jar['XSRF-TOKEN']] : []), ...$headers]);

    // Laravel's call() sends no cookies of its own accord.
    return $json ? $client->json($method, $uri, $data) : $client->call($method, $uri, $data, (fn () => $this->prepareCookiesForRequest())->call($client));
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
            $jar[$name] = $response->getCookie($name, decrypt: ! app(EncryptCookies::class)->isDisabled($name))->getValue();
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
    $instances = requestInstances();
    $queued = Cookie::getQueuedCookies();

    try {
        return $request();
    } finally {
        (fn () => $this->drivers = [$this->getDefaultDriver() => $store])->call($manager);
        app()->instance('session.store', $store);
        app()->instance('request', $current);
        app()->forgetScopedInstances();
        array_walk($instances, fn (mixed $instance, string $abstract) => app()->instance($abstract, $instance));
        Facade::clearResolvedInstance('request');
        Facade::clearResolvedInstance('redirect');
        Auth::forgetGuards();
        Cookie::flushQueuedCookies();
        array_map(fn (SymfonyCookie $cookie) => Cookie::queue($cookie), $queued);
    }
}

/**
 * Have a route run another request once it's done, before its session is
 * saved: the two at once, as they would be without the session lock. Only
 * the next request to the route does. Before it runs, once its session has
 * started and the route's middleware let it through, the other request
 * starts and finishes in between.
 */
function whileRunning(string $name, Closure $other, bool $before = false): void
{
    Route::getRoutes()->refreshNameLookups();
    $route = Route::getRoutes()->getByName($name)->block(null, null);
    $route->computedMiddleware = null;
    $ran = false;
    $route->action['middleware'] = [...array_filter((array) ($route->action['middleware'] ?? []), fn (mixed $middleware) => ! $middleware instanceof Closure), function ($request, $next) use ($other, $before, &$ran) {
        // Once: the requests after it are the browser's next ones.
        $once = function () use ($other, &$ran) {
            if (! $ran) {
                $ran = true;
                test()->meanwhile = meanwhile($other);
            }
        };

        if ($before) {
            $once();
        }

        $response = $next($request);

        if (! $before) {
            $once();
        }

        return $response;
    }];
}

function sessionCookie(): string
{
    return config('session.cookie');
}

/**
 * Whether a session with this ID is kept: on the server, or with the
 * cookie driver in the browser, under a cookie named after it.
 */
function sessionKept(string $id): bool
{
    if (config('session.driver') === 'cookie') {
        return array_key_exists($id, test()->jar);
    }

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

/**
 * The password form, with the CSRF token the browser holds.
 *
 * @return array<string, mixed>
 */
function passwordForm(array $fields = []): array
{
    return ['email' => 'taylor@example.com', 'password' => 'password', '_token' => test()->jar['XSRF-TOKEN'] ?? null, ...$fields];
}

/**
 * Past the few seconds a request sent with a replaced ID still counts as
 * one sent alongside the request that replaced it.
 */
function afterRequestsSentAlongside(): void
{
    test()->travel(ReplacedSessions::SENT_WITHIN + 1)->seconds();
}

/**
 * The "remember me" cookies the browser holds.
 *
 * @return array<string, string>
 */
function rememberCookies(array $jar): array
{
    return array_intersect_key($jar, array_flip([Auth::guard()->getRecallerName(), 'remembered_session']));
}

describe('the passkey options and a password sign in sent together', function () {
    it('keeps the sign in when the options arrive after it', function () {
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        // The options left first, but the sign in took the session lock
        // first, or was simply quicker.
        $signIn = fromBrowser($this->jar, 'POST', '/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertOk();
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');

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
        whileRunning('keyring.login.options', fn () => fromBrowser(test()->jar, 'POST', '/login', passwordForm())->assertOk());

        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');

        $this->jar = arrived($this->jar, $this->meanwhile);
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
    it('keeps the sign in when a second answer to the challenge arrives after the first', function (string $driver) {
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertStatus(202));
        $pending = $this->jar[sessionCookie()];

        // Pressed twice: the first answer signs in, the second finds
        // nothing waiting for it, not even its CSRF token, unless the
        // browser holds the session itself.
        $code = totpCode($totp->secret);
        $first = fromBrowser($this->jar, 'POST', '/login/challenge/totp', ['code' => $code])->assertOk();
        $second = fromBrowser($this->jar, 'POST', '/login/challenge/totp', ['code' => $code])->assertStatus($driver === 'cookie' ? 422 : 419)->assertCookieMissing(sessionCookie());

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
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/billing')->assertStatus(423));
        $stepUp = fromBrowser($this->jar, 'POST', '/confirm/totp', ['code' => totpCode($totp->secret)])->assertOk();
        $page = fromBrowser($this->jar, 'GET', '/confirm');

        $this->jar = arrived(arrived($this->jar, $stepUp), $page);

        expect($this->jar[sessionCookie()])->not->toBe($before)
            ->and(sessionKept($before))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/billing')->assertOk();
    })->with('session drivers');

    it('still signs in a browser that never got the new cookie', function (string $driver) {
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        // The answer to the first sign in was lost on the way, and the
        // button pressed again at once. The guest session went with its
        // CSRF token, and the second press saves nothing. The browser's
        // own copy of a cookie session still has the token, and signs in
        // under an ID of its own.
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $again = fromBrowser($this->jar, 'POST', '/login', passwordForm());

        if ($driver === 'cookie') {
            $this->jar = arrived($this->jar, $again->assertOk()->assertCookie(sessionCookie()));
        } else {
            $this->jar = arrived($this->jar, $again->assertStatus(419)->assertCookieMissing(sessionCookie()));

            // Loaded again later, the login page gets a fresh session.
            afterRequestsSentAlongside();
            $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/login')->assertOk()->assertCookie(sessionCookie()));
            $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        }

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

describe('Keyring\'s session middleware', function () {
    it('stands in for Laravel\'s, wherever Laravel\'s is asked for', function () {
        expect(app(StartSession::class))->toBeInstanceOf(KeyringStartSession::class)
            ->and(app(StartSession::class))->toBe(app(StartSession::class));

        // Keyring's routes and the app's alike list Laravel's.
        Route::getRoutes()->refreshNameLookups();

        foreach (['login', 'keyring.login.options', 'home'] as $name) {
            expect(app('router')->gatherRouteMiddleware(Route::getRoutes()->getByName($name)))->toContain(StartSession::class);
        }
    });

    it('covers a route of the app\'s own in the "web" group', function () {
        Route::middleware(['web', 'auth'])->get('/polled', fn () => 'polled');

        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $poll = fromBrowser($this->jar, 'GET', '/polled')->assertUnauthorized()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');

        $this->jar = arrived(arrived($this->jar, $signIn), $poll);

        expect(sessionKept($guest))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/polled')->assertOk();
    })->with('session drivers');

    it('leaves Laravel\'s alone with overlapping_requests off, and remembers nothing', function () {
        config(['keyring.sessions.overlapping_requests' => false]);
        config(['keyring.features' => array_values(array_diff(Features::all(), [Features::bearerTokens()]))]);
        app()->forgetInstance(StartSession::class);
        useSessionDriver('database');
        $log = keepLog();

        expect(app(StartSession::class)::class)->toBe(StartSession::class);

        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        // As Laravel would: the options put the browser back in the guest
        // session.
        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookie(sessionCookie(), $guest);
        $this->jar = arrived(arrived($this->jar, $signIn), $options);

        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();
        expect(remembered($guest))->toBeNull()->and(warnings($log))->toBe([]);
    });

    // Bearer tokens need Keyring's, which then saves every session as
    // Laravel's would.
    it('starts sessions with Keyring\'s for bearer tokens with overlapping_requests off, and remembers nothing', function () {
        config(['keyring.sessions.overlapping_requests' => false]);
        app()->forgetInstance(StartSession::class);
        useSessionDriver('database');
        $log = keepLog();

        expect(app(StartSession::class))->toBeInstanceOf(KeyringStartSession::class);

        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookie(sessionCookie(), $guest);
        $this->jar = arrived(arrived($this->jar, $signIn), $options);

        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();
        expect(remembered($guest))->toBeNull()->and(warnings($log))->toBe([]);
    });
});

describe('a browser still holding a replaced ID, after the requests sent alongside', function () {
    // The browser's answer to its sign in never came, or a route nothing
    // covers sent the old cookie back. It isn't sent alongside anything any
    // more, so it gets a fresh session, as Laravel would give it.

    it('counts a request as sent alongside for 10 seconds after the ID was replaced, and no longer', function (int $later, bool $alongside) {
        $this->freezeSecond();
        useSessionDriver('database');
        openLoginPage();
        $guest = $this->jar[sessionCookie()];
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();

        $this->travel($later)->seconds();
        $page = fromBrowser([sessionCookie() => $guest], 'GET', '/login')->assertOk();

        $alongside ? $page->assertCookieMissing(sessionCookie()) : $page->assertCookie(sessionCookie());
    })->with([
        'a second before' => [ReplacedSessions::SENT_WITHIN - 1, true],
        'at 10 seconds' => [ReplacedSessions::SENT_WITHIN, false],
    ]);

    it('gets a fresh session that keeps the challenge the passkey options issue', function () {
        $key = new VirtualAuthenticator;
        $row = passkeyRow($this->user, $key);
        Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create(['credential_id' => $row['credential_id'], 'public_key' => $row['credential']]);
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        // The passkey is a second factor for the password.
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertStatus(202);
        afterRequestsSentAlongside();

        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookie(sessionCookie());
        $this->jar = arrived($this->jar, $options);

        // On every driver: the cookie driver's copy of the guest session
        // isn't carried on either.
        expect($this->jar[sessionCookie()])->not->toBe($guest);
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login/passkey', ['credential' => $key->assert($options->json('options'))])->assertOk());
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('keeps what a form post flashes', function () {
        openLoginPage();
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        afterRequestsSentAlongside();

        // The form, loaded in the fresh session, holds its CSRF token.
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/login')->assertOk()->assertCookie(sessionCookie()));
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm(['password' => 'wrong']), json: false)->assertRedirect());

        expect(fromBrowser($this->jar, 'GET', '/flashed')->getContent())->toBe('errors');
    })->with('session drivers');

    it('signs in with the CSRF token of the login page it loads', function () {
        openLoginPage();

        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        fromBrowser($this->jar, 'POST', '/login', passwordForm(['_token' => 'not-the-token']))->assertStatus(419);
        afterRequestsSentAlongside();

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/login')->assertOk()->assertCookie('XSRF-TOKEN'));
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());

        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('is remembered for five minutes, and then is just an ID Laravel doesn\'t know', function (string $driver, int $later, bool $fresh) {
        openLoginPage();
        $guest = $this->jar[sessionCookie()];
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();

        $this->travel($later)->seconds();

        expect(fromBrowser($this->jar, 'GET', '/login')->getCookie(sessionCookie())->getValue() !== $guest)->toBe($fresh);
    })->with('server session drivers')->with([
        'within' => [ReplacedSessions::REMEMBER_FOR - 1, true],
        'after' => [ReplacedSessions::REMEMBER_FOR + 1, false],
    ]);
});

describe('a request sent alongside that changes the session ID itself', function () {
    it('isn\'t signed back in by "remember me" after a step-up, or signed out', function () {
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm(['remember' => true]))->assertOk());
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
        $before = $this->jar[sessionCookie()];

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/billing')->assertStatus(423));
        $stepUp = fromBrowser($this->jar, 'POST', '/confirm/totp', ['code' => totpCode($totp->secret)])->assertOk();
        $page = fromBrowser($this->jar, 'GET', '/confirm')->assertCookieMissing(sessionCookie());

        $this->jar = arrived($this->jar, $stepUp);
        $remembered = rememberCookies($this->jar);
        $this->jar = arrived($this->jar, $page);

        expect($this->jar[sessionCookie()])->not->toBe($before)
            ->and(rememberCookies($this->jar))->toBe($remembered)->toHaveCount(2);
        fromBrowser($this->jar, 'GET', '/billing')->assertOk();
    })->with('session drivers');
});

describe('each way Keyring replaces a session', function () {
    it('keeps a sign-out when a slow request started before it finishes after', function () {
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];

        whileRunning('keyring.sessions.index', fn () => fromBrowser(test()->jar, 'POST', '/logout')->assertSuccessful());

        $slow = fromBrowser($this->jar, 'GET', '/user/sessions')->assertOk()->assertCookieMissing(sessionCookie());

        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $slow);

        expect($this->jar[sessionCookie()])->not->toBe($signedIn)
            ->and(sessionKept($signedIn))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();
    })->with('session drivers');

    it('keeps the verification link a signed-out browser followed', function () {
        $user = User::create(['name' => 'Ada', 'email' => 'ada@example.com', 'password' => 'password']);
        $url = URL::temporarySignedRoute('verification.verify', now()->addHour(), ['id' => $user->id, 'hash' => sha1($user->email)], absolute: false);
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        $link = fromBrowser($this->jar, 'GET', $url)->assertUnauthorized()->assertJsonPath('status', 'sign-in-to-verify');
        $page = fromBrowser($this->jar, 'GET', '/login')->assertOk()->assertCookieMissing(sessionCookie());

        $this->jar = arrived(arrived($this->jar, $link), $page);

        expect($this->jar[sessionCookie()])->not->toBe($guest);
        // Only a browser that followed the link may sign in unverified.
        fromBrowser($this->jar, 'POST', '/login', passwordForm(['email' => 'ada@example.com']))->assertOk();
        expect($user->fresh()->hasVerifiedEmail())->toBeTrue();
    })->with('session drivers');

    it('keeps the session a new sign-in method moves to', function () {
        $key = new VirtualAuthenticator;
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $options = fromBrowser($this->jar, 'POST', '/user/authenticators/passkey', ['password' => 'password'])->assertOk();
        $this->jar = arrived($this->jar, $options);
        $before = $this->jar[sessionCookie()];

        $added = fromBrowser($this->jar, 'POST', '/user/authenticators/passkey/confirm', ['credential' => $key->register($options->json('enrollment.options'))])->assertOk();
        // Signed out on the server drivers, which destroyed its session.
        $list = fromBrowser($this->jar, 'GET', '/user/sessions')->assertCookieMissing(sessionCookie());

        $this->jar = arrived(arrived($this->jar, $added), $list);

        expect($this->jar[sessionCookie()])->not->toBe($before)
            ->and(sessionKept($before))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('remembers the ID before the old session is destroyed', function () {
        $handler = watchDestroyed();
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
        $held = [];

        // The guest session as the password is proved, the pending one as
        // the code signs in, the signed-in one at a step-up, and the one
        // after it at the sign-out.
        openLoginPage();
        $held[] = $this->jar[sessionCookie()];
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertStatus(202));
        $held[] = $this->jar[sessionCookie()];
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login/challenge/totp', ['code' => totpCode($totp->secret)])->assertOk());
        $held[] = $this->jar[sessionCookie()];

        // Long enough for the second factor to lapse, and to be asked again.
        $this->travel(61)->minutes();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/billing')->assertStatus(423));
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/confirm/totp', ['code' => totpCode($totp->secret)])->assertStatus(202));
        $held[] = $this->jar[sessionCookie()];
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/confirm/password', ['password' => 'password'])->assertOk());
        $held[] = $this->jar[sessionCookie()];
        fromBrowser($this->jar, 'POST', '/logout')->assertSuccessful();

        expect(array_intersect_key($handler->destroyed, array_flip($held)))->toBe(array_fill_keys($held, true));
    });

    it('remembers the ID before the old session is destroyed, for a verification link followed signed out', function () {
        $handler = watchDestroyed();
        $user = User::create(['name' => 'Ada', 'email' => 'ada@example.com', 'password' => 'password']);
        $url = URL::temporarySignedRoute('verification.verify', now()->addHour(), ['id' => $user->id, 'hash' => sha1($user->email)], absolute: false);
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        fromBrowser($this->jar, 'GET', $url)->assertUnauthorized();

        expect($handler->destroyed)->toBe([$guest => true]);
    });
});

describe('an enrollment begun while a slower request runs', function () {
    beforeEach(function () {
        // From the test itself: the session driver is only set after this.
        $this->signIn = function () {
            test()->jar = [];
            openLoginPage();
            test()->jar = arrived(test()->jar, fromBrowser(test()->jar, 'POST', '/login', passwordForm())->assertOk());
        };
        $this->begin = fn () => fromBrowser(test()->jar, 'POST', '/user/authenticators/totp', ['password' => 'password'])->assertOk();
        // The slower request started before the enrollment, and saves the
        // session as it was then once the enrollment has been kept in it.
        $this->beginDuringSlowRequest = function () {
            whileRunning('keyring.sessions.index', test()->begin);
            $slow = fromBrowser(test()->jar, 'GET', '/user/sessions')->assertOk();
            test()->jar = arrived(arrived(test()->jar, test()->meanwhile), $slow);

            return test()->meanwhile->json('enrollment.secret');
        };
        $this->confirm = fn (string $secret) => fromBrowser(test()->jar, 'POST', '/user/authenticators/totp/confirm', ['code' => totpCode($secret)]);
    });

    it('can still be confirmed, once', function () {
        ($this->signIn)();
        $secret = ($this->beginDuringSlowRequest)();

        $this->jar = arrived($this->jar, ($this->confirm)($secret)->assertOk());

        expect($this->user->authenticators()->where('factor', 'totp')->count())->toBe(1);
        ($this->confirm)($secret)->assertUnprocessable();
    })->with('session drivers');

    it('wins from the older one the slower request puts back', function () {
        ($this->signIn)();
        $this->jar = arrived($this->jar, ($this->begin)());

        $secret = ($this->beginDuringSlowRequest)();

        ($this->confirm)($secret)->assertOk();
    })->with('session drivers');

    it('can\'t be confirmed once a newer one replaced it, though the slower request put it back', function () {
        ($this->signIn)();
        $this->jar = arrived($this->jar, $first = ($this->begin)());
        ($this->beginDuringSlowRequest)();

        // The step-up gives the session a new ID, and with it only what the
        // session itself holds: the first one.
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/confirm')->assertOk());
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/confirm/password', ['password' => 'password'])->assertOk());

        ($this->confirm)($first->json('enrollment.secret'))->assertUnprocessable()
            ->assertJsonValidationErrors(['code' => __('keyring::keyring.enrollment_expired')]);
        expect($this->user->authenticators()->count())->toBe(0);
    })->with('session drivers');

    it('is the newest there is, when the store still has an older one', function () {
        useSessionDriver('database');
        ($this->signIn)();
        $written = [];
        Event::listen(function (KeyWritten $event) use (&$written) {
            if (str_starts_with($event->key, 'keyring:enrollment:')) {
                $written[] = [$event->key, $event->value];
            }
        });

        ($this->begin)();
        $this->travel(1)->seconds();
        $secret = ($this->begin)()->json('enrollment.secret');

        // As a store that failed over to another one meanwhile has it.
        Cache::store(config('cache.limiter'))->put($written[0][0], $written[0][1], 60);

        ($this->confirm)($secret)->assertOk();
    });

    it('belongs to the session it was begun in', function () {
        useSessionDriver('database');
        ($this->signIn)();
        $secret = ($this->beginDuringSlowRequest)();

        // Another browser of the same account.
        ($this->signIn)();

        ($this->confirm)($secret)->assertUnprocessable()
            ->assertJsonValidationErrors(['code' => __('keyring::keyring.enrollment_expired')]);
    });

    it('is kept encrypted, and gone from the store once it would expire or is confirmed', function () {
        useSessionDriver('database');
        ($this->signIn)();
        $written = [];
        Event::listen(function (KeyWritten $event) use (&$written) {
            if (str_starts_with($event->key, 'keyring:enrollment:')) {
                $written[$event->key] = [$event->value, $event->seconds];
            }
        });

        $secret = ($this->beginDuringSlowRequest)();

        expect($written)->toHaveCount(1);
        $key = array_key_first($written);
        [$value, $seconds] = $written[$key];
        expect($key)->not->toContain($this->jar[sessionCookie()])
            ->and($value)->not->toContain($secret)
            ->and($seconds)->toBeGreaterThan(890)->toBeLessThanOrEqual(901)
            ->and(Cache::store(config('cache.limiter'))->has($key))->toBeTrue();

        ($this->confirm)($secret)->assertOk();

        expect(Cache::store(config('cache.limiter'))->has($key))->toBeFalse();
    });
});

describe('starting and stopping an impersonation', function () {
    beforeEach(function () {
        // What starting asks for is tested with impersonation itself.
        config(['keyring.impersonation.middleware' => []]);
        reloadRoutes();
        overlappingRoutes();
        Route::middleware(['web', 'auth'])->get('/whoami', fn () => (string) Auth::id())->name('whoami');
        // A route of the app's own that moves the session to a new record,
        // without the session lock.
        Route::middleware(['web', 'auth'])->post('/rotate', function (Request $request) {
            app(Sessions::class)->rotate($request);

            return 'rotated';
        })->name('rotate');

        $this->target = User::create(['name' => 'Abigail', 'email' => 'abigail@example.com', 'password' => 'password', 'email_verified_at' => now()]);
        Keyring::allowImpersonationWhen(fn (User $impersonator, User $user) => $impersonator->is($this->user) && $user->is($this->target));

        $this->contested = [];
        Event::listen(SessionContested::class, fn (SessionContested $event) => $this->contested[] = $event);
        Event::listen(RegisteredSessionEnded::class, fn (RegisteredSessionEnded $event) => $event->reason === SessionEndReason::Contested && $this->contested[] = $event);
    });

    // Signed in in each test, on the session driver its dataset chose.
    $signIn = function () {
        openLoginPage();
        test()->jar = arrived(test()->jar, fromBrowser(test()->jar, 'POST', '/login', passwordForm())->assertOk());
    };

    it('keeps the start when a request of the impersonator\'s started before it finishes after', function () use ($signIn) {
        $signIn();
        $admin = $this->jar[sessionCookie()];

        $target = $this->target;
        whileRunning('whoami', fn () => fromBrowser(test()->jar, 'POST', '/impersonate/'.$target->id)->assertSuccessful());

        $slow = fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee((string) $this->user->id)->assertCookieMissing(sessionCookie());

        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $slow);

        expect($this->jar[sessionCookie()])->not->toBe($admin)
            ->and(sessionKept($admin))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee((string) $this->target->id);

        // And back again, to the impersonator's own session.
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'DELETE', '/impersonate')->assertSuccessful());
        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee((string) $this->user->id);
        expect($this->contested)->toBe([]);
    })->with('session drivers');

    it('keeps the way back when a request of the user\'s started before it finishes after', function () use ($signIn) {
        $signIn();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/impersonate/'.$this->target->id)->assertSuccessful());
        $impersonated = $this->jar[sessionCookie()];

        whileRunning('whoami', fn () => fromBrowser(test()->jar, 'DELETE', '/impersonate')->assertSuccessful());

        $slow = fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee((string) $this->target->id)->assertCookieMissing(sessionCookie());

        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $slow);

        expect($this->jar[sessionCookie()])->not->toBe($impersonated)
            ->and(sessionKept($impersonated))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee((string) $this->user->id);
        expect($this->contested)->toBe([]);
    })->with('session drivers');

    it('keeps the impersonation through a rotation of the app\'s own while it lasts', function () use ($signIn) {
        $signIn();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/impersonate/'.$this->target->id)->assertSuccessful());
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/rotate')->assertOk());

        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee((string) $this->target->id);
        $impersonated = collect(app(Sessions::class)->list(request(), $this->target))->where('impersonated', true);
        expect($impersonated)->toHaveCount(1)
            ->and($impersonated->first()['impersonator'])->toBe(['name' => 'Taylor']);

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'DELETE', '/impersonate')->assertSuccessful());
        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee((string) $this->user->id);
        expect($this->contested)->toBe([]);
    })->with('session drivers');

    it('refuses the start when a rotation of the app\'s own lands in the middle of it, moving the impersonator\'s record first', function () use ($signIn) {
        $signIn();
        whileRunning('keyring.impersonation.store', fn () => fromBrowser(test()->jar, 'POST', '/rotate')->assertOk(), before: true);

        $start = fromBrowser($this->jar, 'POST', '/impersonate/'.$this->target->id)->assertForbidden();
        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $start);

        // Still the impersonator, on the record the rotation moved to.
        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee((string) $this->user->id);
        expect($this->contested)->toBe([]);
    })->with('server session drivers');

    it('refuses a rotation of the app\'s own sent on the impersonator\'s session as the start finishes, leaving their parked record to go back to', function () use ($signIn) {
        $signIn();
        whileRunning('keyring.impersonation.store', fn () => fromBrowser(test()->jar, 'POST', '/rotate')->assertClientError());

        $start = fromBrowser($this->jar, 'POST', '/impersonate/'.$this->target->id)->assertSuccessful();
        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $start);

        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee((string) $this->target->id);
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'DELETE', '/impersonate')->assertSuccessful());
        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee((string) $this->user->id);
        expect($this->contested)->toBe([]);
    })->with('server session drivers');
});

describe('signing in, linking and confirming with an identity provider', function () {
    beforeEach(function () {
        $this->idp = withIdentityProvider();
        $this->idp->signIn(['sub' => '42', 'email' => 'taylor@example.com']);
    });

    it('keeps the sign in when the passkey options arrive after it', function () {
        Authenticator::factory()->sso('fake', '42')->for($this->user, 'authenticatable')->create();
        openLoginPage();
        $callback = throughProvider($this->idp, '/auth/fake/redirect');
        $guest = $this->jar[sessionCookie()];

        $signIn = fromBrowser($this->jar, 'GET', $callback, json: false)->assertRedirect('http://localhost/dashboard');
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');

        $this->jar = arrived(arrived($this->jar, $signIn), $options);

        expect($this->jar[sessionCookie()])->not->toBe($guest)
            ->and(sessionKept($guest))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('keeps the sign in when the passkey options started before it and finished after', function () {
        Authenticator::factory()->sso('fake', '42')->for($this->user, 'authenticatable')->create();
        openLoginPage();
        $callback = throughProvider($this->idp, '/auth/fake/redirect');
        $guest = $this->jar[sessionCookie()];

        // The browser comes back from the provider while the login page it
        // left still waits for its options.
        whileRunning('keyring.login.options', fn () => fromBrowser(test()->jar, 'GET', $callback, json: false)->assertRedirect('http://localhost/dashboard'));

        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');

        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $options);

        expect($this->jar[sessionCookie()])->not->toBe($guest)
            ->and(sessionKept($guest))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('keeps the sign in waiting for its second factor', function () {
        Authenticator::factory()->sso('fake', '42')->for($this->user, 'authenticatable')->create();
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
        openLoginPage();
        $callback = throughProvider($this->idp, '/auth/fake/redirect');
        $guest = $this->jar[sessionCookie()];

        $signIn = fromBrowser($this->jar, 'GET', $callback, json: false)->assertRedirect(route('keyring.login.challenge'));
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie());

        $this->jar = arrived(arrived($this->jar, $signIn), $options);

        expect($this->jar[sessionCookie()])->not->toBe($guest)
            ->and(sessionKept($guest))->toBeFalse();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login/challenge/totp', ['code' => totpCode($totp->secret)])->assertOk());
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('keeps the session a new link moves to', function () {
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $started = fromBrowser($this->jar, 'POST', '/user/authenticators/sso', ['provider' => 'fake', 'password' => 'password'])->assertOk();
        $this->jar = arrived($this->jar, $started);
        $callback = $this->idp->approve($started->json('enrollment.url'));
        $before = $this->jar[sessionCookie()];

        $linked = fromBrowser($this->jar, 'GET', $callback, json: false)->assertRedirect()->assertSessionHas('status', 'authenticator-added');
        $list = fromBrowser($this->jar, 'GET', '/user/sessions')->assertCookieMissing(sessionCookie());

        $this->jar = arrived(arrived($this->jar, $linked), $list);

        expect($this->jar[sessionCookie()])->not->toBe($before)
            ->and(sessionKept($before))->toBeFalse()
            ->and($this->user->authenticators()->where('factor', 'sso')->count())->toBe(1);
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('keeps a step-up confirmed at the provider when the confirm page loads after it', function () {
        $this->user->forceFill(['password' => null])->saveQuietly();
        $link = Authenticator::factory()->sso('fake', '42')->for($this->user, 'authenticatable')->create();
        openLoginPage();
        $callback = throughProvider($this->idp, '/auth/fake/redirect');
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', $callback, json: false)->assertRedirect('http://localhost/dashboard'));

        // Long enough for the sign in to need confirming again.
        $this->travel(16)->minutes();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/danger', json: false)->assertRedirect(route('keyring.confirm.challenge')));
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/confirm/sso')->assertOk()->assertJsonPath('props.factor', 'sso'));
        $callback = throughProvider($this->idp, route('keyring.sso.confirm', ['authenticator' => $link->id], absolute: false));
        $before = $this->jar[sessionCookie()];

        $confirmed = fromBrowser($this->jar, 'GET', $callback, json: false)->assertRedirect('http://localhost/danger');
        $page = fromBrowser($this->jar, 'GET', '/confirm')->assertCookieMissing(sessionCookie());

        $this->jar = arrived(arrived($this->jar, $confirmed), $page);

        expect($this->jar[sessionCookie()])->not->toBe($before)
            ->and(sessionKept($before))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/danger')->assertOk();
    })->with('session drivers');

    it('remembers the ID before the old session is destroyed, for each way the callback replaces it', function () {
        $handler = watchDestroyed();
        $link = Authenticator::factory()->sso('fake', '42')->for($this->user, 'authenticatable')->create();
        $held = [];

        // The guest session as the provider signs in, the signed-in one as
        // a second link is added, and the one after it as a step-up is
        // confirmed at the provider.
        openLoginPage();
        $callback = throughProvider($this->idp, '/auth/fake/redirect');
        $held[] = $this->jar[sessionCookie()];
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', $callback, json: false)->assertRedirect('http://localhost/dashboard'));

        $this->idp->signIn(['sub' => '43', 'email' => 'taylor@example.com']);
        $started = fromBrowser($this->jar, 'POST', '/user/authenticators/sso', ['provider' => 'fake', 'password' => 'password'])->assertOk();
        $this->jar = arrived($this->jar, $started);
        $held[] = $this->jar[sessionCookie()];
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', $this->idp->approve($started->json('enrollment.url')), json: false)->assertSessionHas('status', 'authenticator-added'));

        $this->idp->signIn(['sub' => '42', 'email' => 'taylor@example.com']);
        $this->travel(16)->minutes();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/danger', json: false)->assertRedirect(route('keyring.confirm.challenge')));
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/confirm/sso')->assertOk());
        $callback = throughProvider($this->idp, route('keyring.sso.confirm', ['authenticator' => $link->id], absolute: false));
        $held[] = $this->jar[sessionCookie()];
        fromBrowser($this->jar, 'GET', $callback, json: false)->assertRedirect('http://localhost/danger');

        expect(array_intersect_key($handler->destroyed, array_flip($held)))->toBe(array_fill_keys($held, true));
    });
});

describe('where the session starts', function () {
    it('covers a middleware that starts the session itself, with Laravel\'s StartSession', function () {
        Route::middleware([StartsItsOwnSession::class, 'auth'])->get('/api/polled', fn () => 'polled');

        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $poll = fromBrowser($this->jar, 'GET', '/api/polled')->assertUnauthorized()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');

        $this->jar = arrived(arrived($this->jar, $signIn), $poll);

        expect(sessionKept($guest))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/api/polled')->assertOk();
    })->with('session drivers');

    it('covers Sanctum\'s stateful API, whose session middleware runs inside its own', function () {
        useSanctum();

        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $poll = fromFrontend($this->jar, '/api/user')->assertUnauthorized()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');

        $this->jar = arrived(arrived($this->jar, $signIn), $poll);

        expect(sessionKept($guest))->toBeFalse();
        fromFrontend($this->jar, '/api/user')->assertOk()->assertSee('taylor@example.com');
    })->with('session drivers');

    it('keeps a sign-out when a slow request to Sanctum\'s stateful API, past Keyring\'s session middleware, finishes after it', function () {
        useSanctum();
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];

        whileRunning('api.user', fn () => fromBrowser(test()->jar, 'POST', '/logout')->assertSuccessful());

        $slow = fromFrontend($this->jar, '/api/user')->assertOk()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');

        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $slow);

        expect($this->jar[sessionCookie()])->not->toBe($signedIn)
            ->and(sessionKept($signedIn))->toBeFalse();
        fromFrontend($this->jar, '/api/user')->assertUnauthorized();
    })->with('session drivers');

    it('takes the cookies off when the session has no path set', function () {
        config(['session.path' => '']);
        openLoginPage();

        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();

        fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');
    })->with('session drivers');

    it('looks nothing up for a request that sent no session cookie, or one Laravel refused', function () {
        $looked = [];
        Event::listen(RetrievingKey::class, function (RetrievingKey $event) use (&$looked) {
            if (str_starts_with($event->key, 'keyring:replaced-session:')) {
                $looked[] = $event->key;
            }
        });

        fromBrowser([], 'GET', '/login/passkey/options')->assertOk();
        fromBrowser([sessionCookie() => 'not-a-session-id'], 'GET', '/login/passkey/options')->assertOk();
        expect($looked)->toBe([]);

        // Once as the session starts, and again before it's saved.
        openLoginPage();
        fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk();
        expect($looked)->toHaveCount(2);
    });

    it('saves the next request as usual after one that throws', function () {
        Route::middleware('web')->withoutMiddleware(AuthenticateSession::class)->get('/broken', fn () => throw new RuntimeException('Broken.'));
        useSessionDriver('cookie');
        $key = new VirtualAuthenticator;

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $options = fromBrowser($this->jar, 'POST', '/user/authenticators/passkey', ['password' => 'password'])->assertOk();
        $this->jar = arrived($this->jar, $options);
        $before = $this->jar;
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/user/authenticators/passkey/confirm', ['credential' => $key->register($options->json('enrollment.options'))])->assertOk());

        // The browser's copy of the session from before, and the route
        // throws before anything is saved. Adding the passkey moved the
        // session to a new record, so Keyring's session middleware would
        // sign the copy out first: this route doesn't have it.
        $this->withoutExceptionHandling();
        expect(fn () => fromBrowser($before, 'GET', '/broken'))->toThrow(RuntimeException::class, 'Broken.');

        // Under Octane, say: the same session store, and nothing forgotten.
        Auth::forgetGuards();
        $this->withOnlyCookies($this->jar)->withCredentials()->getJson('/user/sessions')->assertOk()->assertCookie(sessionCookie(), $this->jar[sessionCookie()]);
        expect(app('session')->driver()->getHandler())->toBeInstanceOf(CookieSessionHandler::class);
    });
});

describe('what a request sent alongside gives the browser', function () {
    it('takes off every cookie that would undo the new session, set or queued', function () {
        useSessionDriver('database');
        Route::middleware('web')->get('/cookies', function () {
            Cookie::queue('remembered_session', 'queued');

            return response('cookies')->withCookie(cookie(Auth::guard()->getRecallerName(), 'set'))->withCookie(cookie('kept', 'set'));
        });

        openLoginPage();
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();

        fromBrowser($this->jar, 'GET', '/cookies')->assertOk()
            ->assertCookieMissing(sessionCookie())
            ->assertCookieMissing('XSRF-TOKEN')
            ->assertCookieMissing(Auth::guard()->getRecallerName())
            ->assertCookieMissing('remembered_session')
            ->assertCookie('kept', 'set');
    });

    it('saves the request that replaced the ID when Keyring is handed a copy of it, as a form request is', function () {
        useSessionDriver('database');
        Route::middleware(['web', 'auth'])->post('/rotate', function (RotatingRequest $request) {
            app(ReplacedSessions::class)->regenerate($request);

            return 'rotated';
        });

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $before = $this->jar[sessionCookie()];

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/rotate')->assertOk()->assertCookie(sessionCookie()));

        expect($this->jar[sessionCookie()])->not->toBe($before)
            ->and(remembered($before)['keyring'] ?? null)->toBeTrue();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    });

    it('takes a request whose start nothing noted for one sent later', function () {
        expect(app(ReplacedSessions::class)->sentBefore(Request::create('/'), ['at' => now()->getTimestamp(), 'keyring' => true, 'open' => true]))->toBeFalse();
    });
});

describe('while the store is down', function () {
    it('saves sessions as Laravel would while the store is down, and says so', function () {
        app()->singleton(ReplacedSessions::class, fn () => new class(app('cache')) extends ReplacedSessions
        {
            protected function store(): Repository
            {
                throw new RuntimeException('The cache is down.');
            }
        });
        Exceptions::fake();

        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        // Signed in all the same, and the request sent alongside saved.
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookie(sessionCookie(), $guest);

        // Once a minute at most, not on every look.
        Exceptions::assertReported(fn (RuntimeException $e) => $e->getMessage() === 'The cache is down.');
        Exceptions::assertReportedCount(1);

        $this->travel(61)->seconds();
        fromBrowser($this->jar, 'GET', '/login')->assertOk();
        Exceptions::assertReportedCount(2);
    })->with('session drivers');

    it('keeps the session through a password change while the store is down', function () {
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        app()->singleton(ReplacedSessions::class, fn () => new class(app('cache')) extends ReplacedSessions
        {
            protected function store(): Repository
            {
                throw new RuntimeException('The cache is down.');
            }
        });
        Exceptions::fake();

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'PUT', '/user/password', newPassword())->assertOk());

        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');
});

describe('a store that times out after it wrote', function () {
    it('takes the replaced ID it wrote for its own, and keeps the session through a rotation', function () {
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];

        // The record lands, and the store answers too late to say so.
        app()->singleton(ReplacedSessions::class, fn () => new class(app('cache')) extends ReplacedSessions
        {
            protected function store(): Repository
            {
                return new class(parent::store()->getStore()) extends CacheRepository
                {
                    public function add($key, $value, $ttl = null): bool
                    {
                        parent::add($key, $value, $ttl);

                        throw new RuntimeException('The cache timed out.');
                    }
                };
            }
        });
        Exceptions::fake();

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'DELETE', '/user/sessions')->assertOk()->assertCookie(sessionCookie()));

        expect($this->jar[sessionCookie()])->not->toBe($signedIn)
            ->and(remembered($signedIn)['open'] ?? null)->toBeFalse();
        Exceptions::assertReported(fn (RuntimeException $e) => $e->getMessage() === 'The cache timed out.');
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');
});

describe('a request sent with a replaced ID later on', function () {
    it('never brings back what the old session held', function () {
        $key = new VirtualAuthenticator;
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $options = fromBrowser($this->jar, 'POST', '/user/authenticators/passkey', ['password' => 'password'])->assertOk();
        $this->jar = arrived($this->jar, $options);
        $before = $this->jar;

        // Adding a passkey gives the session a new ID and a new record. The
        // copy from before is signed out, and isn't given the old session
        // back either, a copy of a cookie session included.
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/user/authenticators/passkey/confirm', ['credential' => $key->register($options->json('enrollment.options'))])->assertOk());
        afterRequestsSentAlongside();

        $late = fromBrowser($before, 'GET', '/home')->assertUnauthorized()->assertCookie(sessionCookie());
        $before = arrived($before, $late);

        expect($before[sessionCookie()])->not->toBe($this->jar[sessionCookie()])
            ->and(sessionKept($this->jar[sessionCookie()]))->toBeTrue();
        fromBrowser($before, 'GET', '/home')->assertUnauthorized();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('never saves the old ID again, even when the app puts it back', function () {
        Route::middleware('web')->get('/stubborn', function (Request $request) {
            $request->session()->setId($request->cookies->get(sessionCookie()));
            $request->session()->put('stubborn', true);

            return 'stubborn';
        });

        openLoginPage();
        $guest = $this->jar[sessionCookie()];
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        afterRequestsSentAlongside();

        fromBrowser([sessionCookie() => $guest], 'GET', '/stubborn')->assertOk()->assertCookieMissing(sessionCookie());

        expect(app('session')->driver()->getHandler()->read($guest))->toBe('');
    })->with('server session drivers');
});

describe('the store the replaced IDs are kept in', function () {
    it('finds them again on each kind of store', function (string $store) {
        useSessionDriver('database');
        useLimiterStore($store);
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie());
        $this->jar = arrived(arrived($this->jar, $signIn), $options);

        expect(remembered($guest)['keyring'] ?? null)->toBeTrue();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();

        // And later on, a fresh session.
        afterRequestsSentAlongside();
        expect(fromBrowser([sessionCookie() => $guest], 'GET', '/login')->getCookie(sessionCookie())->getValue())->not->toBe($guest);
    })->with(['array', 'file', 'redis', 'database']);

    it('keeps them hashed, in the rate limiter\'s store', function () {
        $this->freezeSecond();
        useSessionDriver('database');
        useLimiterStore('array');

        openLoginPage();
        $guest = $this->jar[sessionCookie()];
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();

        $key = 'keyring:replaced-session:'.hash('sha256', $guest);

        expect(Cache::store('limiter')->get($key))->toMatchArray(['at' => now()->getTimestamp(), 'keyring' => true, 'open' => false])
            ->and(Cache::store(config('cache.default'))->has($key))->toBeFalse()
            ->and(array_filter(array_keys((fn () => $this->storage)->call(Cache::store('limiter')->getStore())), fn (string $key) => str_contains($key, $guest)))->toBe([]);
    });

    it('ignores what it doesn\'t recognise there', function (mixed $value) {
        useLimiterStore('array');
        Cache::store('limiter')->put('keyring:replaced-session:'.hash('sha256', 'some-id'), $value, 60);

        expect(remembered('some-id'))->toBeNull();
    })->with([
        'a number' => 1700000000,
        'a string' => '1700000000',
        'no time' => [['keyring' => true]],
    ]);

    it('takes a record with no say of who replaced it for one the app made', function () {
        useLimiterStore('array');
        Cache::store('limiter')->put('keyring:replaced-session:'.hash('sha256', 'some-id'), ['at' => 1700000000], 60);

        expect(remembered('some-id'))->toBe(['at' => 1700000000, 'keyring' => false, 'open' => false]);
    });
});

describe('a session ID changed without Keyring', function () {
    beforeEach(function () {
        // As Fortify, Breeze or an app's own controllers do it.
        Route::middleware('web')->post('/app/login', function (Request $request) {
            Auth::login(User::where('email', $request->input('email'))->firstOrFail());
            $request->session()->regenerate();

            return 'signed in';
        });
        Route::middleware(['web', 'auth'])->post('/app/logout', function (Request $request) {
            Auth::logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();

            return 'signed out';
        })->name('app.logout');
        Route::middleware('web')->get('/app/regenerate', function (Request $request) {
            $request->session()->regenerate(true);

            return 'regenerated';
        });
    });

    it('is remembered as the request ends, for the passkey options sent alongside', function () {
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        $signIn = fromBrowser($this->jar, 'POST', '/app/login', passwordForm())->assertOk();
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');

        $this->jar = arrived(arrived($this->jar, $signIn), $options);

        expect($this->jar[sessionCookie()])->not->toBe($guest)
            ->and(remembered($guest)['keyring'] ?? null)->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('is written closed, once, as the request ends', function () {
        useSessionDriver('database');
        // A store that adds a key without raising an event for it.
        useLimiterStore('file');
        $written = [];
        Event::listen(KeyWritten::class, function (KeyWritten $event) use (&$written) {
            $written[] = $event->key;
        });

        openLoginPage();
        $guest = $this->jar[sessionCookie()];
        fromBrowser($this->jar, 'POST', '/app/login', passwordForm())->assertOk();

        expect(remembered($guest)['open'] ?? null)->toBeFalse()
            ->and(array_filter($written, fn (string $key) => str_starts_with($key, 'keyring:replaced-session:')))->toBe([]);
    });

    it('keeps the app\'s own sign-out when a slow request started before it finishes after', function () {
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];

        whileRunning('home', fn () => fromBrowser(test()->jar, 'POST', '/app/logout')->assertOk());

        $slow = fromBrowser($this->jar, 'GET', '/home')->assertOk()->assertCookieMissing(sessionCookie());

        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $slow);

        expect($this->jar[sessionCookie()])->not->toBe($signedIn)
            ->and(sessionKept($signedIn))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();
    })->with('session drivers');

    it('never stops the app\'s own sign-out, when another request changed the ID first', function () {
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];

        // Another ID change, finished first, while the sign-out ran: the
        // two are told apart by nothing, so each is saved, and the browser
        // keeps the last answer, as Laravel would. (A copy of a cookie
        // session would be signed out by Keyring's session middleware, as
        // the sign-out revoked its record.)
        whileRunning('app.logout', fn () => fromBrowser(test()->jar, 'GET', '/app/regenerate')->assertOk());

        $signOut = fromBrowser($this->jar, 'POST', '/app/logout')->assertOk()->assertCookie(sessionCookie());

        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $signOut);

        expect($this->jar[sessionCookie()])->not->toBe($signedIn)
            ->and(remembered($signedIn)['keyring'] ?? null)->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();
    })->with('server session drivers');
});

describe('impersonation, as lab404/laravel-impersonate does it', function () {
    beforeEach(function () {
        $this->ada = User::create(['name' => 'Ada', 'email' => 'ada@example.com', 'password' => 'password', 'email_verified_at' => now()]);
    });

    it('takes over another user and leaves again', function (string $driver, bool $regenerate) {
        impersonation($regenerate);
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $before = $this->jar[sessionCookie()];

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/impersonate/'.$this->ada->id)->assertOk()->assertSee('ada@example.com'));
        expect($this->jar[sessionCookie()] !== $before)->toBe($regenerate);
        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee('ada@example.com');

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/impersonate/leave')->assertOk()->assertSee('taylor@example.com'));
        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee('taylor@example.com');
    })->with('session drivers')->with(['regenerating' => true, 'keeping the ID' => false]);

    it('keeps the takeover, and the leaving, when a slow request started before each finishes after', function () {
        impersonation(regenerate: true);
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());

        whileRunning('whoami', fn () => fromBrowser(test()->jar, 'POST', '/impersonate/'.test()->ada->id)->assertOk());
        $slow = fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee('taylor@example.com')->assertCookieMissing(sessionCookie());
        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $slow);
        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee('ada@example.com');

        whileRunning('whoami', fn () => fromBrowser(test()->jar, 'POST', '/impersonate/leave')->assertOk());
        $slow = fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee('ada@example.com')->assertCookieMissing(sessionCookie());
        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $slow);
        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee('taylor@example.com');
    })->with('session drivers');

    it('can\'t tell a takeover that keeps the ID from the slow request, which undoes it as Laravel would', function () {
        impersonation(regenerate: false);
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());

        whileRunning('whoami', fn () => fromBrowser(test()->jar, 'POST', '/impersonate/'.test()->ada->id)->assertOk());
        $slow = fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertCookie(sessionCookie());
        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $slow);

        fromBrowser($this->jar, 'GET', '/whoami')->assertOk()->assertSee('taylor@example.com');
    })->with('server session drivers');
});

it('signs out a stolen copy of a cookie session, and keeps this browser, when a request sent alongside finds its ID replaced', function () {
    useSessionDriver('cookie');
    Route::middleware(['web', 'auth'])->post('/regenerate', function (Request $request) {
        $request->session()->regenerate(true);

        return 'regenerated';
    });

    openLoginPage();
    $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
    $stolen = $this->jar;

    // A route of the app's own gives the session a new ID and keeps its
    // record. "Sign out other sessions", sent alongside with the ID from
    // before, moves the session to a new record only its answer holds,
    // which signs out every copy from before. Another request replacing
    // the ID first is no contest: the record is what tells copies apart.
    $regenerated = fromBrowser($this->jar, 'POST', '/regenerate')->assertOk();
    $others = fromBrowser($this->jar, 'DELETE', '/user/sessions')->assertOk();
    $this->jar = arrived(arrived($this->jar, $regenerated), $others);

    // Once the replaced ID is forgotten, only the record stands in the way.
    $this->travel(ReplacedSessions::REMEMBER_FOR + 1)->seconds();

    fromBrowser($stolen, 'GET', '/home')->assertUnauthorized();
    fromBrowser($this->jar, 'GET', '/home')->assertOk();
    expect(SecurityEvent::query()->where('type', 'session_contested')->exists())->toBeFalse();
});

it('keeps nothing of a request on the one middleware every request goes through, as under Octane', function () {
    $middleware = app(StartSession::class);
    $state = (array) $middleware;

    openLoginPage();
    $guest = $this->jar[sessionCookie()];

    // The sign in runs in the middle of the options, through the same
    // middleware.
    whileRunning('keyring.login.options', fn () => fromBrowser(test()->jar, 'POST', '/login', passwordForm())->assertOk());
    $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie());
    $this->jar = arrived(arrived($this->jar, $this->meanwhile), $options);

    // Then this browser's next request and another browser's are saved as
    // usual.
    fromBrowser($this->jar, 'GET', '/home')->assertOk()->assertCookie(sessionCookie(), $this->jar[sessionCookie()]);
    expect(fromBrowser([], 'GET', '/login')->assertCookie(sessionCookie())->getCookie(sessionCookie())->getValue())->not->toBe($guest)
        ->and(app(StartSession::class))->toBe($middleware)
        ->and((array) $middleware)->toBe($state);
})->with('session drivers');

it('gives no bearer token for a session another request replaced while it ran', function () {
    useSessionDriver('database');
    $guest = fromBrowser([], 'GET', '/login', headers: ['Keyring-Session' => 'bearer'])->assertOk()->headers->get(BearerTokens::HEADER);
    $bearer = ['Authorization' => 'Bearer '.$guest];

    // The sign in runs in the middle of the options, with the same token.
    whileRunning('keyring.login.options', fn () => fromBrowser([], 'POST', '/login', passwordForm(), headers: $bearer)->assertOk());
    fromBrowser([], 'GET', '/login/passkey/options', headers: $bearer)->assertOk()->assertHeaderMissing(BearerTokens::HEADER);
    $token = $this->meanwhile->headers->get(BearerTokens::HEADER);

    expect($token)->toBeString()->not->toBe($guest);
    fromBrowser([], 'GET', '/home', headers: ['Authorization' => 'Bearer '.$token])->assertOk();
    fromBrowser([], 'GET', '/home', headers: $bearer)->assertUnauthorized();
});

describe('an app with a StartSession of its own', function () {
    // Bearer tokens warn of their own, which the tests that turn them on
    // look for.
    beforeEach(function () {
        config(['keyring.features' => array_values(array_diff(Features::all(), [Features::bearerTokens()]))]);
    });

    it('is left alone, and told once in the log', function () {
        $log = keepLog();
        useSessionDriver('database');
        app()->singleton(StartSession::class, fn ($app) => new AppStartSession($app->make(SessionManager::class), fn () => $app->make(CacheFactory::class)));

        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        // Laravel's behaviour, the options putting the guest session back.
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookie(sessionCookie(), $guest);

        // Each process makes the middleware again.
        app()->forgetInstance(StartSession::class);
        fromBrowser([], 'GET', '/login')->assertOk();

        // Once for the middleware, and once as Keyring replaced a session
        // its own didn't start.
        expect(app(StartSession::class))->toBeInstanceOf(AppStartSession::class)
            ->and(remembered($guest))->toBeNull()
            ->and(warnings($log))->toHaveCount(2)
            ->and(warnings($log)[0])->toContain(AppStartSession::class)->toContain(KeyringStartSession::class)
            ->and(warnings($log)[1])->toContain("its StartSession didn't start");
    });

    it('says nothing with overlapping_requests and bearer tokens off', function () {
        config(['keyring.sessions.overlapping_requests' => false]);
        config(['keyring.features' => array_values(array_diff(Features::all(), [Features::bearerTokens()]))]);
        $log = keepLog();
        useSessionDriver('database');
        app()->singleton(StartSession::class, fn ($app) => new AppStartSession($app->make(SessionManager::class), fn () => $app->make(CacheFactory::class)));

        openLoginPage();
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();

        expect(warnings($log))->toBe([]);
    });

    it('says bearer tokens do nothing with overlapping_requests off and bearer tokens on', function () {
        config(['keyring.sessions.overlapping_requests' => false, 'keyring.features' => Features::all()]);
        $log = keepLog();
        useSessionDriver('database');
        app()->singleton(StartSession::class, fn ($app) => new AppStartSession($app->make(SessionManager::class), fn () => $app->make(CacheFactory::class)));

        openLoginPage();
        app()->forgetInstance(StartSession::class);
        fromBrowser([], 'GET', '/login')->assertOk();

        expect(warnings($log))->toHaveCount(1)
            ->and(warnings($log)[0])->toContain(AppStartSession::class)->toContain('bearer session tokens are on')->toContain('"Bearer Tokens"')->not->toContain('undoing');
    });

    it('says both, each once, with overlapping_requests and bearer tokens on', function () {
        config(['keyring.features' => Features::all()]);
        $log = keepLog();
        useSessionDriver('database');
        app()->singleton(StartSession::class, fn ($app) => new AppStartSession($app->make(SessionManager::class), fn () => $app->make(CacheFactory::class)));

        openLoginPage();
        app()->forgetInstance(StartSession::class);
        fromBrowser([], 'GET', '/login')->assertOk();

        expect(warnings($log))->toHaveCount(2)
            ->and(warnings($log)[0])->toContain('undoing')->toContain('"Requests That Overlap a Sign In"')
            ->and(warnings($log)[1])->toContain('bearer session tokens are on')->toContain('"Bearer Tokens"');
    });

    it('says bearer tokens do nothing when a session it started is put in the container as it is', function (bool $overlapping) {
        config(['keyring.sessions.overlapping_requests' => $overlapping, 'keyring.features' => Features::all()]);
        $log = keepLog();
        useSessionDriver('database');
        app()->instance(StartSession::class, new StartSession(app(SessionManager::class), fn () => app(CacheFactory::class)));

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        fromBrowser($this->jar, 'POST', '/logout')->assertSuccessful();

        $bearer = array_values(array_filter(warnings($log), fn (string $warning) => str_contains($warning, 'bearer session tokens are on')));

        expect($bearer)->toHaveCount(1)
            ->and($bearer[0])->toContain('"Bearer Tokens"')
            ->and(warnings($log))->toHaveCount($overlapping ? 2 : 1);
    })->with(['overlapping_requests on' => [true], 'overlapping_requests off' => [false]]);

    it('is told about in the log when a session it started is put in the container as it is', function () {
        $log = keepLog();
        useSessionDriver('database');
        app()->instance(StartSession::class, new StartSession(app(SessionManager::class), fn () => app(CacheFactory::class)));

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        fromBrowser($this->jar, 'POST', '/logout')->assertSuccessful();

        expect(warnings($log))->toHaveCount(1)
            ->and(warnings($log)[0])->toContain("its StartSession didn't start");
    });

    it('is covered when it extends Keyring\'s', function () {
        $log = keepLog();
        useSessionDriver('database');
        AppKeyringStartSession::$called = [];
        app()->singleton(StartSession::class, fn ($app) => new AppKeyringStartSession($app->make(SessionManager::class), fn () => $app->make(CacheFactory::class)));

        openLoginPage();
        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie());
        $this->jar = arrived(arrived($this->jar, $signIn), $options);

        fromBrowser($this->jar, 'GET', '/home')->assertOk();
        expect(warnings($log))->toBe([])
            ->and(array_unique(AppKeyringStartSession::$called))->toBe(['handle', 'startSession', 'saveSession']);
    });

    it('is covered when it uses Keyring\'s trait in a subclass of another package\'s', function () {
        $log = keepLog();
        useSessionDriver('database');
        app()->singleton(StartSession::class, fn ($app) => new AppTraitStartSession($app->make(SessionManager::class), fn () => $app->make(CacheFactory::class)));

        openLoginPage();
        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie());
        $this->jar = arrived(arrived($this->jar, $signIn), $options);

        fromBrowser($this->jar, 'GET', '/home')->assertOk();
        expect(warnings($log))->toBe([]);
    });

    it('is told about in the log when it uses the trait but overrides what the trait runs', function (string $class) {
        $log = keepLog();
        useSessionDriver('database');
        app()->singleton(StartSession::class, fn ($app) => new $class($app->make(SessionManager::class), fn () => $app->make(CacheFactory::class)));

        // Whatever it answers: the handle() here doesn't start a session.
        fromBrowser([], 'GET', '/login');

        expect(warnings($log))->toHaveCount(1)
            ->and(warnings($log)[0])->toContain($class);
    })->with([
        'handle()' => OwnHandleStartSession::class,
        'shouldSave()' => OwnShouldSaveStartSession::class,
        'handleStatefulRequest()' => OwnStatefulStartSession::class,
        'removeCookies()' => OwnRemoveCookiesStartSession::class,
    ]);

    it('is covered when a class above or below the one using the trait declares what the trait runs', function (string $class, Closure $ran) {
        $log = keepLog();
        useSessionDriver('database');
        app()->singleton(StartSession::class, fn ($app) => new $class($app->make(SessionManager::class), fn () => $app->make(CacheFactory::class)));

        openLoginPage();
        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie());
        $this->jar = arrived(arrived($this->jar, $signIn), $options);

        fromBrowser($this->jar, 'GET', '/home')->assertOk();
        expect(warnings($log))->toBe([])
            ->and($ran())->toBeTrue();
    })->with([
        'handleStatefulRequest() above' => [StatefulAboveStartSession::class, fn () => StatefulVendorStartSession::$handled > 0],
        'handleStatefulRequest() below' => [StatefulBelowStartSession::class, fn () => StatefulBelowStartSession::$handled > 0],
        // The trait's wins over the other package's, which never runs.
        'removeCookies() above' => [RemoveCookiesAboveStartSession::class, fn () => true],
        'removeCookies() below' => [RemoveCookiesBelowStartSession::class, fn () => RemoveCookiesBelowStartSession::$removed > 0],
    ]);

    it('looks at each class once', function () {
        $log = keepLog();
        useSessionDriver('database');
        app()->singleton(StartSession::class, fn ($app) => new OwnShouldSaveStartSession($app->make(SessionManager::class), fn () => $app->make(CacheFactory::class)));
        app(StartSession::class);

        // Told it's fine after all, with the daily warning forgotten: made
        // again, it takes what it found the first time.
        (fn () => $this->runsTrait[OwnShouldSaveStartSession::class] = true)->call(app()->getProvider(KeyringServiceProvider::class));
        Cache::flush();
        app()->forgetInstance(StartSession::class);
        app(StartSession::class);

        expect(warnings($log))->toHaveCount(1);
    });

    it('says nothing for a guest with no session cookie whose session Keyring replaces', function (string $how) {
        $log = keepLog();
        useSessionDriver('database');
        Route::middleware('web')->get('/fresh', function (Request $request) use ($how) {
            $given = $request;

            if ($how === 'built afresh') {
                // As Livewire builds one, with none of the served request's attributes.
                $given = Request::create('/fresh');
                $given->setLaravelSession($request->session());
            } elseif ($how === 'served, with another in the container') {
                app()->instance('request', Request::create('/other'));
            }

            try {
                app(ReplacedSessions::class)->regenerate($given);
            } finally {
                app()->instance('request', $request);
            }

            return 'fresh';
        });

        fromBrowser([], 'GET', '/fresh')->assertOk()->assertCookie(sessionCookie());

        expect(warnings($log))->toBe([]);
    })->with(['served', 'built afresh', 'served, with another in the container']);

    it('is covered when a class below the one using the trait overrides its methods and calls the parent', function () {
        $log = keepLog();
        useSessionDriver('database');
        app()->singleton(StartSession::class, fn ($app) => new AppTraitChildStartSession($app->make(SessionManager::class), fn () => $app->make(CacheFactory::class)));

        openLoginPage();
        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie());
        $this->jar = arrived(arrived($this->jar, $signIn), $options);

        fromBrowser($this->jar, 'GET', '/home')->assertOk();
        expect(warnings($log))->toBe([])
            ->and(AppTraitChildStartSession::$saved)->not->toBe([]);
    });

    it('is told about in the log when a route lists it by name', function () {
        $log = keepLog();
        Route::middleware([EncryptCookies::class, AddQueuedCookiesToResponse::class, AppStartSession::class])->get('/own', fn () => 'own');

        fromBrowser([], 'GET', '/own')->assertOk();

        expect(warnings($log))->toHaveCount(1)
            ->and(warnings($log)[0])->toContain(AppStartSession::class);
    });
});

it('says once in the log when the replaced IDs are kept in an array store, outside the tests', function () {
    useSessionDriver('database');
    useLimiterStore('array');
    $log = keepLog();
    $looked = 0;
    Event::listen(RetrievingKey::class, function (RetrievingKey $event) use (&$looked) {
        $looked += (int) ($event->key === 'keyring:warned:array-limiter');
    });
    app()['env'] = 'production';

    try {
        openLoginPage();
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk();
    } finally {
        app()['env'] = 'testing';
    }

    // Looked at once in the process, however often the store is used.
    expect(warnings($log))->toHaveCount(1)
        ->and(warnings($log)[0])->toContain('array store')
        ->and($looked)->toBe(1);
});

it('says nothing of a store every process shares, outside the tests', function () {
    useSessionDriver('database');
    useLimiterStore('file');
    $log = keepLog();
    app()['env'] = 'production';

    try {
        openLoginPage();
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
    } finally {
        app()['env'] = 'testing';
    }

    expect(warnings($log))->toBe([]);
});

describe('timing', function () {
    it('counts the few seconds from when a slow sign in answers, not from when it began', function () {
        $this->freezeSecond();
        useSessionDriver('database');
        // Slow mail sent on signing in, say.
        Event::listen(Login::class, fn () => test()->travel(ReplacedSessions::SENT_WITHIN + 5)->seconds());

        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie());
        $this->jar = arrived(arrived($this->jar, $signIn), $options);

        expect($this->jar[sessionCookie()])->not->toBe($guest);
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    });

    it('keeps the record open while the sign in runs, and closes it as it answers', function () {
        $this->freezeSecond();
        useSessionDriver('database');
        useLimiterStore('array');
        openLoginPage();
        $guest = $this->jar[sessionCookie()];
        Event::listen(Login::class, fn () => test()->during = remembered($guest));

        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();

        expect($this->during)->toBe(['at' => now()->getTimestamp(), 'keyring' => true, 'open' => true])
            ->and(remembered($guest))->toBe(['at' => now()->getTimestamp(), 'keyring' => true, 'open' => false]);
    });

    it('counts every request sent while a slow sign in still runs as sent alongside', function () {
        useSessionDriver('database');
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        // The lock is left out: here the sign in would hold it.
        Route::getRoutes()->refreshNameLookups();
        Route::getRoutes()->getByName('keyring.login.options')->block(null, null);

        // Fifteen seconds into a slow sign in, the options are asked for,
        // and they answer before it does.
        Event::listen(Login::class, function () {
            test()->travel(15)->seconds();
            test()->meanwhile = meanwhile(fn () => fromBrowser(test()->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie()));
            test()->travel(5)->seconds();
        });

        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $signIn);

        expect($this->jar[sessionCookie()])->not->toBe($guest);
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    });

    it('stops counting a record as open a minute on, in case the request that opened it died', function (int $later, bool $alongside) {
        $this->freezeSecond();
        useSessionDriver('database');
        openLoginPage();
        $guest = $this->jar[sessionCookie()];
        app(ReplacedSessions::class)->remember(Request::create('/'), $guest, keyring: true);

        $this->travel($later)->seconds();
        $page = fromBrowser([sessionCookie() => $guest], 'GET', '/login')->assertOk();

        $alongside ? $page->assertCookieMissing(sessionCookie()) : $page->assertCookie(sessionCookie());
    })->with([
        'a second before' => [ReplacedSessions::OPEN_FOR - 1, true],
        'at a minute' => [ReplacedSessions::OPEN_FOR, false],
    ]);

    it('counts a request that waited for the session lock as sent when it arrived', function () {
        $handler = watchDestroyed();
        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        // The options arrive, and wait for the lock while a sign in that
        // took it first runs for longer than the few seconds. (The lock
        // itself is left out: here the options would hold it.)
        Route::getRoutes()->refreshNameLookups();
        Route::getRoutes()->getByName('keyring.login.options')->block(null, null);
        $handler->beforeRead = function () {
            test()->meanwhile = meanwhile(fn () => fromBrowser(test()->jar, 'POST', '/login', passwordForm())->assertOk());
            test()->travel(ReplacedSessions::SENT_WITHIN + 1)->seconds();
        };

        $options = fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie());
        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $options);

        expect($this->jar[sessionCookie()])->not->toBe($guest);
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    });
});

describe('replacements that go wrong, or come in an unusual shape', function () {
    it('still gives the session a new ID, and revokes its record, when moving it to a new record fails', function () {
        useSessionDriver('cookie');
        Route::middleware(['web', 'auth'])->post('/rotate-broken', function (Request $request) {
            app(SessionsWithBrokenRegistry::class)->rotate($request);
        });

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];
        $stolen = $this->jar;

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/rotate-broken')->assertServerError()->assertCookie(sessionCookie()));

        // A new ID, and the old one stays replaced. The record is revoked,
        // so a copy of the cookie is cut off, and this browser with it.
        expect($this->jar[sessionCookie()])->not->toBe($signedIn)
            ->and(remembered($signedIn)['open'] ?? null)->toBeFalse();
        afterRequestsSentAlongside();
        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();
        $this->travel(ReplacedSessions::REMEMBER_FOR + 1)->seconds();
        fromBrowser($stolen, 'GET', '/home')->assertUnauthorized();
    });

    it('still gives the session a new ID, and revokes its record, when remembering the ID it replaces fails', function () {
        Route::middleware(['web', 'auth'])->post('/rotate-unremembered', function (Request $request) {
            app(SessionsWithFailingReplacing::class)->rotate($request);
        });

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];
        $session = app(Sessions::class)->active($this->user)->sole();

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/rotate-unremembered')->assertServerError()->assertCookie(sessionCookie()));

        expect($this->jar[sessionCookie()])->not->toBe($signedIn)
            ->and(app(SessionRegistry::class)->find($session->id)->revokedAt)->not->toBeNull()
            ->and(app(Sessions::class)->active($this->user))->toBeEmpty();
        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();
    })->with('session drivers');

    it('remembers the ID the served request was sent with, for a request built afresh', function () {
        $handler = watchDestroyed();
        Route::middleware('web')->post('/rebuilt', function (Request $request) {
            // As Livewire's persistent middleware builds one.
            $rebuilt = Request::create('/rebuilt', 'POST');
            $rebuilt->setLaravelSession($request->session());
            app(ReplacedSessions::class)->regenerate($rebuilt);

            return 'rebuilt';
        });

        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        fromBrowser($this->jar, 'POST', '/rebuilt')->assertOk()->assertCookie(sessionCookie());

        expect($handler->destroyed)->toBe([$guest => true])
            ->and(remembered($guest)['keyring'] ?? null)->toBeTrue();
    });

    it('saves the request that replaced the ID when Keyring is handed it twice, through different copies', function (string $uri) {
        useSessionDriver('database');
        Route::middleware(['web', 'auth'])->post('/rotate-twice', function (Request $request) {
            foreach ([1, 2] as $time) {
                $rebuilt = Request::create('/rotate-twice', 'POST');
                $rebuilt->setLaravelSession($request->session());
                app(Sessions::class)->rotate($rebuilt);
            }

            return 'rotated';
        });
        Route::middleware(['web', 'auth'])->post('/rotate-copy', function (RotatingRequest $request) {
            app(ReplacedSessions::class)->replace(app('request'));
            app(Sessions::class)->rotate($request);

            return 'rotated';
        });

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $before = $this->jar[sessionCookie()];

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', $uri)->assertOk()->assertCookie(sessionCookie()));

        expect($this->jar[sessionCookie()])->not->toBe($before)
            ->and(remembered($before)['open'] ?? null)->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with([
        'built afresh each time' => '/rotate-twice',
        'served, then as a form request' => '/rotate-copy',
    ]);

    it('stays remembered when the session handler fails to destroy the old session, and signs that browser out', function () {
        $handler = watchDestroyed();
        Route::middleware(['web', 'auth'])->post('/rotate', fn (Request $request) => tap('rotated', fn () => app(Sessions::class)->rotate($request)));

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];

        $handler->failDestroys = 1;
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/rotate')->assertServerError()->assertCookieMissing(sessionCookie()));

        // The session had moved to a new record that no browser holds now,
        // so that is revoked as well as the one the old ID names.
        expect(remembered($signedIn)['open'] ?? null)->toBeFalse()
            ->and(app(Sessions::class)->active($this->user))->toBeEmpty();
        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized()->assertCookieMissing(sessionCookie());
        afterRequestsSentAlongside();
        $late = fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized()->assertCookie(sessionCookie());
        expect($late->getCookie(sessionCookie())->getValue())->not->toBe($signedIn);
    });

    it('keeps the ID remembered when a rotation fails while another sent alongside destroyed it', function () {
        $handler = watchDestroyed();
        Route::middleware(['web', 'auth'])->post('/rotate', fn (Request $request) => tap('rotated', fn () => app(Sessions::class)->rotate($request)))->name('rotate');

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];

        // The first rotation fails to destroy the session; the second, run
        // while the first is still on its way, does.
        $handler->failDestroys = 1;
        whileRunning('rotate', fn () => fromBrowser(test()->jar, 'POST', '/rotate'));

        fromBrowser($this->jar, 'POST', '/rotate')->assertServerError()->assertCookieMissing(sessionCookie());

        expect(remembered($signedIn))->not->toBeNull()
            ->and($handler->read($signedIn))->toBe('');

        $this->travel(ReplacedSessions::OPEN_FOR + 1)->seconds();
        $late = fromBrowser([sessionCookie() => $signedIn], 'GET', '/home')->assertUnauthorized()->assertCookie(sessionCookie());
        expect($late->getCookie(sessionCookie())->getValue())->not->toBe($signedIn);
    });

    it('remembers the ID again when its record ran out while the request that replaced it ran', function () {
        useSessionDriver('database');
        useLimiterStore('array');
        Route::middleware(['web', 'auth'])->post('/slow-rotate', function (Request $request) {
            app(ReplacedSessions::class)->replace($request);
            test()->travel(ReplacedSessions::REMEMBER_FOR + 1)->seconds();
            $request->session()->regenerate(true);

            return 'rotated';
        });

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];

        fromBrowser($this->jar, 'POST', '/slow-rotate')->assertOk()->assertCookie(sessionCookie());

        expect(remembered($signedIn))->toBe(['at' => now()->getTimestamp(), 'keyring' => true, 'open' => false]);
    });

    it('saves a request that found the ID remembered, once the record is gone', function () {
        useSessionDriver('database');
        useLimiterStore('array');
        Route::middleware(['web', 'auth'])->get('/forgotten', function (Request $request) {
            Cache::store('limiter')->forget('keyring:replaced-session:'.hash('sha256', (string) $request->cookies->get(sessionCookie())));

            return 'forgotten';
        });

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];
        app(ReplacedSessions::class)->remember(Request::create('/'), $signedIn, keyring: true);

        fromBrowser($this->jar, 'GET', '/forgotten')->assertOk()->assertCookie(sessionCookie(), $signedIn);
    });

    it('leaves alone a record of the same ID written since by a request it outlived', function (bool $regenerate) {
        useSessionDriver('database');
        useLimiterStore('array');
        Route::middleware(['web', 'auth'])->post('/outlived', function (Request $request) use ($regenerate) {
            $key = 'keyring:replaced-session:'.hash('sha256', (string) $request->cookies->get(sessionCookie()));
            app(ReplacedSessions::class)->replace($request);

            test()->travel(ReplacedSessions::REMEMBER_FOR + 1)->seconds();
            Cache::store('limiter')->put($key, ['at' => now()->getTimestamp(), 'keyring' => true, 'open' => true, 'nonce' => 'theirs'], ReplacedSessions::REMEMBER_FOR);

            if ($regenerate) {
                $request->session()->regenerate(true);
            }

            return 'outlived';
        });

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $signedIn = $this->jar[sessionCookie()];

        fromBrowser($this->jar, 'POST', '/outlived')->assertOk();

        expect(Cache::store('limiter')->get('keyring:replaced-session:'.hash('sha256', $signedIn))['nonce'])->toBe('theirs');
    })->with(['changing the ID' => true, 'keeping it' => false]);
});

/*
 * Someone holds a stolen copy of the session cookie, and sends a request that
 * gives the session a new ID while the owner's change on the same session is
 * on its way. Each new ID comes with a new registry record that only the
 * request that made it knows. Whichever order the two run in, no copy from
 * before the change stays signed in after it: the change is refused, as the
 * copy moved the session to a record the owner's browser doesn't hold, or
 * the copy is signed out with the rest, its record being the one the change
 * moved on from.
 *
 * Keyring's routes for both take the session lock, so they run one after the
 * other ("first"). Without it ("together", as a route of the app's own that
 * doesn't take the lock would), the copy's request runs in the middle of the
 * owner's: the record the owner's browser is on is revoked by then, so the
 * change is refused, or the change finds it lost the race and revokes
 * wherever the record went.
 */
describe('a stolen copy of the session, and a change sent with it', function () {
    it('refuses a password change that waited for the copy to sign out the others', function (string $driver) {
        signedInWithCopy();
        $this->stolen = arrived($this->stolen, fromBrowser($this->stolen, 'DELETE', '/user/sessions')->assertOk());

        fromBrowser($this->jar, 'PUT', '/user/password', newPassword())->assertStatus($driver === 'cookie' ? 401 : 419)->assertCookieMissing(sessionCookie());

        expect(Hash::check('password', $this->user->fresh()->password))->toBeTrue();
    })->with('session drivers');

    it('signs out the copy when it waited for the password change', function () {
        signedInWithCopy();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'PUT', '/user/password', newPassword())->assertOk());

        expect(fromBrowser($this->stolen, 'DELETE', '/user/sessions')->status())->toBeIn([401, 419]);
        fromBrowser($this->stolen, 'GET', '/home')->assertUnauthorized();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('refuses the password change when the copy signs out the others while it runs', function () {
        signedInWithCopy();
        whileRunning('user-password.update', fn () => fromBrowser(test()->stolen, 'DELETE', '/user/sessions')->assertOk(), before: true);

        fromBrowser($this->jar, 'PUT', '/user/password', newPassword())->assertUnauthorized();

        expect(Hash::check('password', $this->user->fresh()->password))->toBeTrue();
        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();
    })->with('session drivers');

    it('keeps the address when the copy signed out the others first, which cancels the change', function () {
        signedInWithCopy();
        $change = readyEmailChange($this->user);

        $this->stolen = arrived($this->stolen, fromBrowser($this->stolen, 'DELETE', '/user/sessions')->assertOk());
        fromBrowser($this->jar, 'POST', "/email-changes/{$change->id}/confirm", ['token' => 'confirm'], json: false);

        expect($this->user->fresh()->email)->toBe('taylor@example.com')
            ->and($change->fresh()->cancelled_at)->not->toBeNull();
    })->with('server session drivers');

    it('signs out the copy when it waited for the email change', function () {
        signedInWithCopy();
        $change = readyEmailChange($this->user);

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', "/email-changes/{$change->id}/confirm", ['token' => 'confirm'])->assertOk()->assertJsonPath('status', 'email-changed'));

        expect(fromBrowser($this->stolen, 'DELETE', '/user/sessions')->status())->toBeIn([401, 419]);
        fromBrowser($this->stolen, 'GET', '/home')->assertUnauthorized();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
        expect($this->user->fresh()->email)->toBe('new@example.com');
    })->with('server session drivers');

    it('signs out the copy when it signs out the others while the email change runs', function () {
        signedInWithCopy();
        $change = readyEmailChange($this->user);
        whileRunning('keyring.sessions.destroy-others', fn () => fromBrowser(test()->jar, 'POST', "/email-changes/{$change->id}/confirm", ['token' => 'confirm'])->assertOk()->assertJsonPath('status', 'email-changed'), before: true);

        $others = fromBrowser($this->stolen, 'DELETE', '/user/sessions')->assertOk()->assertCookieMissing(sessionCookie());
        $this->jar = arrived($this->jar, $this->meanwhile);
        $this->stolen = arrived($this->stolen, $others);

        expect($this->user->fresh()->email)->toBe('new@example.com');
        fromBrowser($this->stolen, 'GET', '/home')->assertUnauthorized();
    })->with('server session drivers');

    it('refuses to add a passkey that waited for the copy to step up', function () {
        signedInWithCopy();
        $credential = stepUpAndPasskeyUnderWay();

        $this->stolen = arrived($this->stolen, fromBrowser($this->stolen, 'POST', '/confirm/password', ['password' => 'password'])->assertOk());

        expect(fromBrowser($this->jar, 'POST', '/user/authenticators/passkey/confirm', ['credential' => $credential, 'sign_out_others' => true])->status())->toBeIn([401, 419])
            ->and($this->user->authenticators()->where('factor', 'passkey')->exists())->toBeFalse();
    })->with('server session drivers');

    it('signs out the copy when its step-up waited for a new passkey', function () {
        signedInWithCopy();
        $credential = stepUpAndPasskeyUnderWay();

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/user/authenticators/passkey/confirm', ['credential' => $credential, 'sign_out_others' => true])->assertOk());

        expect(fromBrowser($this->stolen, 'POST', '/confirm/password', ['password' => 'password'])->status())->toBeIn([401, 419]);
        fromBrowser($this->stolen, 'GET', '/home')->assertUnauthorized();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('server session drivers');

    it('refuses to add a passkey when the copy steps up while it runs', function (string $driver, bool $signOutOthers) {
        signedInWithCopy();
        $credential = stepUpAndPasskeyUnderWay();
        whileRunning('keyring.authenticators.confirm', fn () => fromBrowser(test()->stolen, 'POST', '/confirm/password', ['password' => 'password'])->assertOk(), before: true);

        // The step-up moved the session to a record only the copy holds.
        fromBrowser($this->jar, 'POST', '/user/authenticators/passkey/confirm', ['credential' => $credential, 'sign_out_others' => $signOutOthers])->assertUnauthorized();

        expect($this->user->authenticators()->where('factor', 'passkey')->exists())->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();
    })->with('session drivers')->with(['signing out the others' => true, 'keeping them' => false]);
});

/*
 * The copy can end up on a session ID of its own while the owner's browser
 * carries on with the old one: a request on the old ID, which takes no lock,
 * saves the old session again after the copy's request destroyed it (Laravel
 * saves every request with sessions.overlapping_requests off, and Keyring
 * can't tell with the store down), or a route of the app's own gives the
 * copy a new ID with Laravel's regenerate(). The session lock and the replaced
 * IDs both go by the ID, so neither sees the two. The registry record does:
 * the copy's change moved the session to a record only it holds, so the
 * owner's browser is signed out rather than kept as "this session" by a
 * password change the copy would ride through, and the owner's change moves
 * on from the record a copy holds.
 */
describe('a stolen copy on a session ID of its own', function () {
    it('leaves no copy on the record a later password change keeps, with overlapping_requests off', function () {
        config(['keyring.sessions.overlapping_requests' => false]);

        copySignsOutTheOthersWhileTheOldSessionIsSavedAgain();
        ownerChangesThePasswordOnceSignedInAgain(refused: config('session.driver') === 'database' ? 419 : 401);
    })->with('server session drivers');

    it('leaves no copy on the record a later password change keeps, while the store is down', function () {
        app()->singleton(ReplacedSessions::class, fn () => new class(app('cache')) extends ReplacedSessions
        {
            protected function store(): Repository
            {
                throw new RuntimeException('The cache is down.');
            }
        });
        Exceptions::fake();

        copySignsOutTheOthersWhileTheOldSessionIsSavedAgain();
        ownerChangesThePasswordOnceSignedInAgain(refused: config('session.driver') === 'database' ? 419 : 401);
    })->with('server session drivers');

    it('signs out a copy that a route of the app\'s own gave a new ID, when the owner changes the password', function () {
        config(['keyring.sessions.overlapping_requests' => false]);
        copyRegenerates();

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'PUT', '/user/password', newPassword())->assertOk());

        fromBrowser($this->stolen, 'GET', '/home')->assertUnauthorized();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('signs out a copy that a route of the app\'s own gave a new ID, when the owner changes the password in the few seconds after', function () {
        // With overlapping_requests on, the old ID counts as replaced, so the
        // owner's browser only gets the few seconds after to change it in.
        copyRegenerates(after: false);

        fromBrowser($this->jar, 'PUT', '/user/password', newPassword())->assertOk();

        expect(Hash::check('a long passphrase, with symbols!', $this->user->fresh()->password))->toBeTrue();
        fromBrowser($this->stolen, 'GET', '/home')->assertUnauthorized();
    })->with('session drivers');

    it('refuses the owner\'s password change once a copy that a route of the app\'s own gave a new ID has signed out the others', function () {
        config(['keyring.sessions.overlapping_requests' => false]);
        copyRegenerates();
        $this->stolen = arrived($this->stolen, fromBrowser($this->stolen, 'DELETE', '/user/sessions')->assertOk());

        ownerChangesThePasswordOnceSignedInAgain();
    })->with('session drivers');
});

/*
 * A copy of the "remember me" cookies, sent with no session cookie, has its
 * user loaded by Laravel's guard before the owner's password change cycles
 * the remember token, and reaches Sessions::resume() after the change has
 * signed out the other sessions, keeping the record the owner's browser is
 * on, but before the change gives that browser its new record. The copy
 * moves the record on first, so the change finds it gone, and ends it for
 * both rather than leave the copy's record behind. The record the owner's
 * browser is on, which "remember me" carried on rather than revoked, is
 * revoked too, so that browser is signed out as revoked, not taken for a
 * used cookie.
 */
describe('a copy of the "remember me" cookies resuming while a password change signs out the others', function () {
    it('leaves the copy no session once the change is over', function (string $driver) {
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm(['remember' => true]))->assertOk());
        $copy = rememberCookies($this->jar);
        $owner = app(Sessions::class)->active($this->user)->sole();
        $before = $this->user->fresh()->only(['password', 'remember_token']);
        $ran = false;
        $ended = [];

        app()->bind(Sessions::class, SessionsRunningFirst::class);
        SessionsRunningFirst::$beforeRotating = function () use ($copy, $before, &$ran) {
            $ran = true;
            $user = test()->user;

            // The user as the guard read it, before the change saved the
            // password and cycled the token.
            $after = $user->fresh()->only(['password', 'remember_token']);
            $user->newQuery()->whereKey($user->getKey())->update($before);

            try {
                test()->meanwhile = meanwhile(fn () => fromBrowser($copy, 'GET', '/home')->assertOk());
            } finally {
                $user->newQuery()->whereKey($user->getKey())->update($after);
            }
        };

        $changed = fromBrowser($this->jar, 'PUT', '/user/password', newPassword())->assertOk();
        $copy = arrived($copy, $this->meanwhile);
        $this->jar = arrived($this->jar, $changed);
        Event::listen(function (SessionEnded $event) use (&$ended) {
            $ended[] = $event->reason;
        });

        // The copy did resume, and the change's own move to a new record
        // found it and ended it, for the owner's browser too.
        expect($ran)->toBeTrue()
            ->and(app(Sessions::class)->active($this->user))->toBeEmpty()
            ->and(app(SessionRegistry::class)->find($owner->id)->revokedAt)->not->toBeNull()
            ->and(SecurityEvent::query()->where('type', 'session_contested')->count())->toBe(1);
        fromBrowser($copy, 'GET', '/home')->assertUnauthorized();
        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();

        expect($ended)->toBe(['revoked', 'revoked'])
            ->and(SecurityEvent::query()->where('type', 'remember_me_reused')->exists())->toBeFalse();
    })->with('session drivers');
});

/*
 * The rate limit on password changes and signing out everywhere else runs
 * before the session middleware, so a request on a record that has ended is
 * counted before it's signed out. A copy of a cookie session can be sent
 * again and again until the cookie runs out, and each would have spent one
 * of the six the owner's session gets, on the record the owner moved on to.
 */
describe('an old copy of a cookie session sent again to the routes with their own rate limit', function () {
    it('doesn\'t spend the owner\'s count, and is still signed out', function () {
        useSessionDriver('cookie');
        signedInWithCopy();

        // The owner signs out everywhere else, which moves this session to a
        // new record and ends the one the copy is on.
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'DELETE', '/user/sessions')->assertOk());

        // Once the replaced ID is no longer remembered, which would give the
        // copy an empty session: the cookie still holds the session itself.
        $this->travel(ReplacedSessions::REMEMBER_FOR + 1)->seconds();

        // The copy, sent again with the same cookies each time, is signed
        // out each time, before the limiter counts it.
        foreach (range(1, 7) as $ignored) {
            fromBrowser($this->stolen, 'DELETE', '/user/sessions')->assertUnauthorized();
        }

        // The owner still has all of the session's six.
        foreach (range(1, 5) as $ignored) {
            $this->jar = arrived($this->jar, fromBrowser($this->jar, 'DELETE', '/user/sessions')->assertOk());
        }

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'PUT', '/user/password', newPassword())->assertOk());
        fromBrowser($this->jar, 'DELETE', '/user/sessions')->assertTooManyRequests();
        expect(Hash::check('a long passphrase, with symbols!', $this->user->fresh()->password))->toBeTrue();
    });
});

/*
 * A browser's address or user agent changes, and the requests it sends
 * together next each find the change and step up (a risk response at the
 * Request checkpoint). Only one of them moves the session to a new record.
 * That's the same browser, not a contest: each of the others joins the
 * record it moved to, so the browser carries on on one session, whichever
 * answer it keeps.
 */
describe('requests from one browser that step up together', function () {
    it('keeps the browser on one session, and says nothing of a contest', function (string $driver) {
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm(), headers: ['User-Agent' => CHROME])->assertOk());
        $jar = $this->jar;
        $ran = false;

        Keyring::risk()->signals([new SessionFingerprintChanged(score: 95)])
            ->respond(function (Risk $risk, Checkpoint $at) use ($jar, &$ran) {
                if ($at !== Checkpoint::Request || ! $risk->isElevated()) {
                    return Action::allow();
                }

                // The other request runs, and steps up, while this one is
                // about to.
                if (! $ran) {
                    $ran = true;
                    test()->meanwhile = meanwhile(fn () => fromBrowser($jar, 'GET', '/home', headers: ['User-Agent' => FIREFOX])->assertOk());
                }

                return Action::stepUp();
            });

        $first = fromBrowser($this->jar, 'GET', '/home', headers: ['User-Agent' => FIREFOX])->assertOk();
        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $first);

        $active = app(Sessions::class)->active($this->user);

        expect($ran)->toBeTrue()
            ->and($active)->toHaveCount(1)
            ->and($active->sole()->userAgent)->toBe(FIREFOX)
            ->and(SecurityEvent::query()->where('type', 'session_contested')->exists())->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home', headers: ['User-Agent' => FIREFOX])->assertOk();
        expect(app(Sessions::class)->active($this->user)->sole()->id)->toBe($active->sole()->id);
    })->with('session drivers');

    it('doesn\'t join a copy to the record signing out the others moved the session to', function (string $driver) {
        // A signal of the app's own that fires on the same address and
        // browser, as "arrived without its device cookie" would. The
        // record signing out the others moves the session to keeps those,
        // so it's no step-up the copy was sent alongside.
        Keyring::risk()->signals([new class extends Signal
        {
            public function assess(Assessment $assessment): Finding
            {
                return new Finding('no_device_cookie', 95, 'The session arrived without its device cookie.');
            }

            public function checkpoints(): array
            {
                return [Checkpoint::Request];
            }
        }]);

        copyStepsUpWhileTheOwnerSignsOutTheOthers();
    })->with('session drivers');

    it('doesn\'t join a copy whose long user agent ends differently to the record signing out the others moved the session to', function (string $driver) {
        // Only the first 500 characters are kept, so the copy's user agent
        // is stored as the owner's, though its whole one names Edge.
        $owner = CHROME.' '.str_repeat('x', 500);
        Keyring::risk()->signals([new SessionFingerprintChanged(score: 95)]);

        copyStepsUpWhileTheOwnerSignsOutTheOthers($owner, substr($owner, 0, 500).' Edg/1');
    })->with('session drivers');

    it('doesn\'t join a copy to the record signing out the others moved the session to when the old one\'s user agent changed under it', function (string $driver) {
        // The same signal of the app's own, on the same address and browser.
        Keyring::risk()->signals([new class extends Signal
        {
            public function assess(Assessment $assessment): Finding
            {
                return new Finding('no_device_cookie', 95, 'The session arrived without its device cookie.');
            }

            public function checkpoints(): array
            {
                return [Checkpoint::Request];
            }
        }]);

        // A request that only noted a new user agent, as a risk response
        // that doesn't step up does, updated the record in place after the
        // rotation read it: the rotation's new record has the user agent
        // from before, which the record it moved on from no longer has.
        copyStepsUpWhileTheOwnerSignsOutTheOthers(rotated: fn (string $record) => app(SessionRegistry::class)->update($record, ['userAgent' => FIREFOX]));
    })->with('session drivers');
});

/**
 * The copy's request is stepped up while the owner signs out the other
 * sessions, which moves the session to a new record with the address and
 * browser it had. The copy isn't carried on to that record: its next request
 * is signed out, and the owner's browser carries on.
 */
function copyStepsUpWhileTheOwnerSignsOutTheOthers(string $owner = CHROME, ?string $copy = null, ?Closure $rotated = null): void
{
    Route::middleware(['web', 'auth'])->get('/held', fn (Request $request) => ['record' => $request->session()->get(Sessions::KEY)]);

    openLoginPage();
    test()->jar = arrived(test()->jar, fromBrowser(test()->jar, 'POST', '/login', passwordForm(), headers: ['User-Agent' => $owner])->assertOk());
    test()->stolen = test()->jar;
    $jar = test()->jar;
    $ran = false;

    $record = app(Sessions::class)->active(test()->user)->sole()->id;

    Keyring::risk()->respond(function (Risk $risk, Checkpoint $at) use ($jar, $owner, $rotated, $record, &$ran) {
        if ($at !== Checkpoint::Request || $ran) {
            return Action::allow();
        }

        $ran = true;
        test()->meanwhile = meanwhile(fn () => fromBrowser($jar, 'DELETE', '/user/sessions', headers: ['User-Agent' => $owner])->assertOk());
        $rotated?->__invoke($record);

        return $risk->isElevated() ? Action::stepUp() : Action::allow();
    });

    $first = fromBrowser(test()->stolen, 'GET', '/held', headers: ['User-Agent' => $copy ?? $owner])->assertOk();
    test()->jar = arrived(test()->jar, test()->meanwhile);
    test()->stolen = arrived(test()->stolen, $first);
    $rotated = app(Sessions::class)->active(test()->user)->sole();

    expect($ran)->toBeTrue()
        ->and($first->json('record'))->not->toBe($rotated->id);
    fromBrowser(test()->stolen, 'GET', '/home', headers: ['User-Agent' => $copy ?? $owner])->assertUnauthorized();
    fromBrowser(test()->jar, 'GET', '/home', headers: ['User-Agent' => $owner])->assertOk();
    expect(app(Sessions::class)->active(test()->user)->sole()->id)->toBe($rotated->id);
}

/*
 * The user signs out while a request sent alongside gives the session a new
 * record ("sign out other sessions"). The sign-out's answer, sent with the
 * session from before, isn't saved, so the browser keeps the rotation's
 * cookie. The sign-out follows the session to its new record and ends that
 * too, so the browser is signed out all the same.
 */
describe('signing out while a request sent alongside rotates the session', function () {
    it('signs the browser out of the record the rotation moved it to', function (string $driver) {
        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        whileRunning('logout', fn () => fromBrowser(test()->jar, 'DELETE', '/user/sessions')->assertOk(), before: true);

        $out = fromBrowser($this->jar, 'POST', '/logout')->assertSuccessful();
        $this->jar = arrived(arrived($this->jar, $this->meanwhile), $out);

        expect(app(Sessions::class)->active($this->user))->toBeEmpty()
            ->and(SecurityEvent::query()->where('type', 'session_contested')->exists())->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();
    })->with('session drivers');
});

/*
 * When two requests holding one session are seen giving it a new ID at once,
 * nothing says which is the owner's: the session ends for both, and that's
 * said on its own (SessionContested, "contested"), not as a revocation from
 * the sessions list, as it may be someone else at work.
 */
describe('a contested session', function () {
    beforeEach(function () {
        $this->contested = [];
        $this->endReasons = [];
        Event::listen(function (SessionContested $event) {
            $this->contested[] = $event;
        });
        Event::listen(function (RegisteredSessionEnded $event) {
            $this->endReasons[] = $event->reason;
        });
    });

    it('says nothing when another request replaced the session ID first and kept the record', function () {
        // The cookie driver keeps what a replaced ID held in the browser,
        // so the request sent with it is still signed in. A route of the
        // app's own, or following an email verification link, gives the
        // session a new ID and leaves the record as it was, so the
        // rotation sent alongside moves it on as usual.
        useSessionDriver('cookie');
        Route::middleware(['web', 'auth'])->post('/rotate', fn (Request $request) => tap('rotated', fn () => app(Sessions::class)->rotate($request)));
        Route::middleware(['web', 'auth'])->post('/regenerate', function (Request $request) {
            $request->session()->regenerate(true);

            return 'regenerated';
        });

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $session = app(Sessions::class)->active($this->user)->sole();

        fromBrowser($this->jar, 'POST', '/regenerate')->assertOk();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/rotate')->assertOk());

        expect($this->contested)->toBe([])
            ->and($this->endReasons)->toBe([])
            ->and(app(Sessions::class)->active($this->user)->sole()->id)->not->toBe($session->id)
            ->and(SecurityEvent::query()->where('type', 'session_contested')->exists())->toBeFalse();
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    });

    it('says so when a change finds the record it was on moved on without it, and ends the record it moved to', function () {
        // Moved on while the change ran, as a copy's request on a session
        // ID of its own would.
        Route::middleware(['web', 'auth'])->post('/moved-then-rotate', function (Request $request) {
            $session = app(Sessions::class)->current($request);
            app(SessionRegistry::class)->replace($session->id, test()->moved = $session->with(['id' => Str::random(40), 'origin' => $session->origin()]), revoke: true);
            app(Sessions::class)->rotate($request);

            return 'rotated';
        });

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/moved-then-rotate', headers: ['User-Agent' => FIREFOX])->assertOk());
        $moved = $this->moved;
        $entry = SecurityEvent::query()->where('type', 'session_contested')->sole();

        expect($this->contested)->toHaveCount(1)
            ->and($this->contested[0]->user->is($this->user))->toBeTrue()
            ->and($this->contested[0]->session->id)->toBe($moved->id)
            ->and($this->contested[0]->handle)->toBe(app(Sessions::class)->handle($moved))
            ->and($this->endReasons)->toBe([SessionEndReason::Contested])
            ->and(app(Sessions::class)->active($this->user))->toBeEmpty()
            ->and($entry->severity)->toBe(Severity::Warning)
            ->and($entry->device_id)->toBe($moved->deviceId)
            ->and($entry->user_agent)->toBe(FIREFOX);
        fromBrowser($this->jar, 'GET', '/home')->assertUnauthorized();
    })->with('session drivers');

    it('says nothing when the session had already ended some other way', function () {
        // A sign-out everywhere that landed while the change ran, say.
        Route::middleware(['web', 'auth'])->post('/revoked-then-rotate', function (Request $request) {
            app(SessionRegistry::class)->revoke(app(Sessions::class)->current($request)->id);
            app(Sessions::class)->rotate($request);

            return 'rotated';
        });

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());

        fromBrowser($this->jar, 'POST', '/revoked-then-rotate')->assertOk();

        expect($this->contested)->toBe([])
            ->and($this->endReasons)->toBe([SessionEndReason::Revoked])
            ->and(SecurityEvent::query()->where('type', 'session_contested')->exists())->toBeFalse();
    })->with('session drivers');
});

/**
 * A route of the app's own gives the copy a new ID with Laravel's
 * regenerate(), which keeps the session's registry record, while the
 * owner's browser carries on with the old one.
 */
function copyRegenerates(bool $after = true): void
{
    Route::middleware(['web', 'auth'])->post('/regenerate', function (Request $request) {
        $request->session()->regenerate();

        return 'regenerated';
    });

    signedInWithCopy();
    test()->stolen = arrived(test()->stolen, fromBrowser(test()->stolen, 'POST', '/regenerate')->assertOk());
    expect(test()->stolen[sessionCookie()])->not->toBe(test()->jar[sessionCookie()]);

    if ($after) {
        afterRequestsSentAlongside();
    }
}

/**
 * The copy signs out the other sessions while the owner's request on the old
 * ID, which takes no lock, is still running. That request saves the old
 * session again once the copy's has destroyed it, so the owner's browser
 * carries on with the old ID and the copy with a new one.
 */
function copySignsOutTheOthersWhileTheOldSessionIsSavedAgain(): void
{
    signedInWithCopy();
    $old = test()->jar[sessionCookie()];

    whileRunning('home', fn () => fromBrowser(test()->stolen, 'DELETE', '/user/sessions')->assertOk(), before: true);
    fromBrowser(test()->jar, 'GET', '/home')->assertOk();
    test()->stolen = arrived(test()->stolen, test()->meanwhile);

    // Laravel's database handler updates the row it read, and finds none
    // to update, so it doesn't bring the session back: the owner's browser
    // has lost it either way there.
    expect(test()->stolen[sessionCookie()])->not->toBe($old)
        ->and(test()->jar[sessionCookie()])->toBe($old)
        ->and(sessionKept($old))->toBe(config('session.driver') !== 'database');
}

/**
 * The copy moved the session to a record only it holds, so the owner's
 * browser, still on the old ID, is signed out (401), and its password change
 * is refused rather than keep the copy as "this session". A browser whose
 * session is gone altogether is refused for its token instead (419). Signed
 * in again, the owner changes the password, which signs the copy out.
 */
function ownerChangesThePasswordOnceSignedInAgain(int $refused = 401): void
{
    afterRequestsSentAlongside();
    expect(fromBrowser(test()->jar, 'PUT', '/user/password', newPassword())->status())->toBe($refused)
        ->and(Hash::check('password', test()->user->fresh()->password))->toBeTrue();

    test()->jar = [];
    openLoginPage();
    test()->jar = arrived(test()->jar, fromBrowser(test()->jar, 'POST', '/login', passwordForm())->assertOk());
    test()->jar = arrived(test()->jar, fromBrowser(test()->jar, 'PUT', '/user/password', newPassword())->assertOk());

    expect(Hash::check('a long passphrase, with symbols!', test()->user->fresh()->password))->toBeTrue();
    fromBrowser(test()->stolen, 'GET', '/home')->assertUnauthorized();
    fromBrowser(test()->jar, 'GET', '/home')->assertOk();
}

/**
 * The browser signs in, and someone takes a copy of its cookies.
 */
function signedInWithCopy(): void
{
    openLoginPage();
    test()->jar = arrived(test()->jar, fromBrowser(test()->jar, 'POST', '/login', passwordForm())->assertOk());
    test()->stolen = test()->jar;
}

/**
 * A new password the rules take, with the current one.
 *
 * @return array<string, string>
 */
function newPassword(): array
{
    return ['current_password' => 'password', 'password' => 'a long passphrase, with symbols!', 'password_confirmation' => 'a long passphrase, with symbols!'];
}

/**
 * A change of address confirmed from the new one, waiting only for the
 * "confirm" token to be posted from a browser.
 */
function readyEmailChange(User $user): PendingChange
{
    $change = new PendingChange([
        'attribute' => 'email',
        'value' => 'new@example.com',
        'previous_value' => 'taylor@example.com',
        'confirm_token' => PendingChange::hashToken('confirm'),
        'revert_token' => PendingChange::hashToken('revert'),
        'expires_at' => now()->addDay(),
    ]);

    return tap($change, fn (PendingChange $change) => $change->authenticatable()->associate($user)->save());
}

/**
 * The browser signed in with a password has begun adding a passkey, and a
 * couple of minutes on, a page of the app's that wants a password proved in
 * the last minute has asked it to step up. The passkey's answer to send,
 * once the copy of its cookies has been taken.
 *
 * @return array<string, mixed>
 */
function stepUpAndPasskeyUnderWay(): array
{
    Route::middleware(['web', 'auth', 'keyring.fresh:1m'])->get('/moments', fn () => 'moments');
    $options = fromBrowser(test()->jar, 'POST', '/user/authenticators/passkey', ['password' => 'password'])->assertOk();
    test()->jar = arrived(test()->jar, $options);
    test()->travel(2)->minutes();
    test()->jar = arrived(test()->jar, fromBrowser(test()->jar, 'GET', '/moments')->assertStatus(423));
    test()->stolen = test()->jar;

    return new VirtualAuthenticator()->register($options->json('enrollment.options'));
}

/**
 * Keep the replaced IDs in a store of this kind.
 */
function useLimiterStore(string $store): void
{
    config(['cache.limiter' => 'limiter', 'cache.stores.limiter' => match ($store) {
        'array' => ['driver' => 'array'],
        'file' => ['driver' => 'file', 'path' => test()->cacheFiles = sys_get_temp_dir().'/keyring-cache-'.bin2hex(random_bytes(6))],
        'redis' => ['driver' => 'redis', 'connection' => 'limiter', 'prefix' => useRedis()],
        'database' => ['driver' => 'database', 'table' => useCacheTable(), 'connection' => null],
    }]);
}

/**
 * The table Laravel's database cache store keeps its keys in, made with the
 * test migrations.
 */
function useCacheTable(): string
{
    return 'cache';
}

/**
 * The Redis or Valkey server at REDIS_HOST, through phpredis, and a prefix
 * of the test's own for the cache to keep its keys under, emptied
 * afterwards. Skipped without one, unless KEYRING_REQUIRE_REDIS is set, as
 * in CI.
 */
function useRedis(): string
{
    $missing = function (string $why) {
        getenv('KEYRING_REQUIRE_REDIS') ? test()->fail($why) : test()->markTestSkipped($why);
    };

    if (! extension_loaded('redis')) {
        $missing('The redis extension isn\'t loaded.');
    }

    config([
        'database.redis.client' => 'phpredis',
        'database.redis.options' => [],
        'database.redis.limiter' => ['host' => env('REDIS_HOST', '127.0.0.1'), 'port' => (int) env('REDIS_PORT', 6379), 'database' => 0],
    ]);

    try {
        Redis::connection('limiter')->ping();
    } catch (Throwable) {
        $missing('No Redis server at '.env('REDIS_HOST', '127.0.0.1').'.');
    }

    return test()->redis = 'keyring-test-'.bin2hex(random_bytes(6)).':';
}

/**
 * The replaced ID's record, if it's remembered.
 *
 * @return array{at: int, keyring: bool, open: bool}|null
 */
function remembered(string $id): ?array
{
    return app(ReplacedSessions::class)->find($id);
}

/**
 * Laravel's guard, made to sign in and out as lab404/laravel-impersonate's
 * quietLogin() and quietLogout() do, with or without updateSession(), which
 * gives the session a new ID. It keeps who took over in the session.
 *
 * Keyring's own session middleware signs out a session whose user changes
 * under it like that ("other_user"), so these routes start the session
 * without it.
 */
function impersonation(bool $regenerate): void
{
    $middleware = [EncryptCookies::class, AddQueuedCookiesToResponse::class, StartSession::class, PreventRequestForgery::class, SubstituteBindings::class, 'auth'];

    $quietLogout = fn () => (function () {
        $this->clearUserDataFromStorage();
        $this->user = null;
        $this->loggedOut = true;
    })->call(Auth::guard());

    $quietLogin = function (User $user) use ($regenerate) {
        $guard = Auth::guard();

        (function () use ($user, $regenerate) {
            $regenerate ? $this->updateSession($user->getAuthIdentifier()) : $this->session->put($this->getName(), $user->getAuthIdentifier());
        })->call($guard);

        $guard->setUser($user);
    };

    Route::middleware($middleware)->post('/impersonate/leave', function (Request $request) use ($quietLogout, $quietLogin) {
        $by = User::findOrFail($request->session()->pull('impersonated_by'));
        $quietLogout();
        $quietLogin($by);

        return $by->email;
    });
    Route::middleware($middleware)->post('/impersonate/{user}', function (Request $request, User $user) use ($quietLogout, $quietLogin) {
        $request->session()->put('impersonated_by', Auth::id());
        $quietLogout();
        $quietLogin($user);

        return $user->email;
    })->whereNumber('user');
    Route::middleware($middleware)->get('/whoami', fn () => Auth::user()->email)->name('whoami');
}

/**
 * Sanctum's stateful API, for the app's own frontend on this host, with
 * Keyring's session middleware as its authenticate_session.
 */
function useSanctum(): void
{
    config([
        'sanctum.stateful' => ['localhost'],
        'sanctum.middleware.encrypt_cookies' => EncryptCookies::class,
        'sanctum.middleware.validate_csrf_token' => PreventRequestForgery::class,
        'sanctum.middleware.authenticate_session' => AuthenticateSession::class,
    ]);

    Route::middleware([EnsureFrontendRequestsAreStateful::class, 'auth'])->get('/api/user', fn (Request $request) => $request->user()->email)->name('api.user');
}

/**
 * A request from the app's own frontend, which Sanctum gives a session.
 *
 * @param  array<string, string>  $jar
 */
function fromFrontend(array $jar, string $uri): TestResponse
{
    return fromBrowser($jar, 'GET', $uri, headers: ['Referer' => 'http://localhost/']);
}

/**
 * Send the app's log to memory.
 */
function keepLog(): TestHandler
{
    config(['logging.default' => 'memory']);

    return logTo();
}

/**
 * The warnings logged.
 *
 * @return list<string>
 */
function warnings(TestHandler $log): array
{
    return array_values(array_map(fn (LogRecord $record) => $record->message, array_filter($log->getRecords(), fn (LogRecord $record) => $record->level === Level::Warning)));
}

/**
 * Laravel's CSRF check, which the suite otherwise skips as it skips it for
 * every test.
 */
class CheckedRequestForgery extends PreventRequestForgery
{
    protected function runningUnitTests()
    {
        return false;
    }
}

/**
 * A middleware that starts the session itself, with Laravel's StartSession
 * in a pipeline of its own, as Sanctum's does for a stateful API.
 */
class StartsItsOwnSession
{
    public function handle(Request $request, Closure $next): mixed
    {
        return new Pipeline(app())->send($request)
            ->through([EncryptCookies::class, AddQueuedCookiesToResponse::class, StartSession::class, PreventRequestForgery::class])
            ->then(fn (Request $request) => $next($request));
    }
}

/**
 * Keep sessions in files, through a handler that notes, for each session
 * it destroys, whether its ID was remembered as replaced by then.
 */
function watchDestroyed(): DestroyWatchingHandler
{
    $handler = new DestroyWatchingHandler(new FileSessionHandler(new Filesystem, test()->files = sys_get_temp_dir().'/keyring-sessions-'.bin2hex(random_bytes(6)), 120));
    File::ensureDirectoryExists(test()->files);
    app('session')->extend('watched', fn () => $handler);
    config(['session.driver' => 'watched']);

    return $handler;
}

/**
 * Notes, for each session it destroys, whether its ID was remembered as
 * replaced by then.
 */
class DestroyWatchingHandler implements SessionHandlerInterface
{
    /** @var array<string, bool> */
    public array $destroyed = [];

    /**
     * Run once, before the next read: what happens while a request waits
     * for the session lock.
     */
    public ?Closure $beforeRead = null;

    /**
     * How many of the next destroys fail.
     */
    public int $failDestroys = 0;

    public function __construct(protected SessionHandlerInterface $handler) {}

    public function open(string $path, string $name): bool
    {
        return $this->handler->open($path, $name);
    }

    public function close(): bool
    {
        return $this->handler->close();
    }

    public function read(string $id): string|false
    {
        if (($before = $this->beforeRead) !== null) {
            $this->beforeRead = null;
            $before();
        }

        return $this->handler->read($id);
    }

    public function write(string $id, string $data): bool
    {
        return $this->handler->write($id, $data);
    }

    public function destroy(string $id): bool
    {
        if ($this->failDestroys > 0) {
            $this->failDestroys--;

            throw new RuntimeException('The session store is down.');
        }

        $this->destroyed[$id] = app(ReplacedSessions::class)->find($id) !== null;

        return $this->handler->destroy($id);
    }

    public function gc(int $max_lifetime): int|false
    {
        return $this->handler->gc($max_lifetime);
    }
}

/**
 * A form request, which the app is handed as a copy of the request it
 * serves.
 */
class RotatingRequest extends FormRequest
{
    /**
     * @return array<string, mixed>
     */
    public function rules(): array
    {
        return [];
    }
}

/**
 * An app's own session middleware, extending Laravel's.
 */
class AppStartSession extends StartSession {}

/**
 * An app's own session middleware, extending Keyring's, with Laravel's
 * signatures for the methods Keyring's overrides.
 */
class AppKeyringStartSession extends KeyringStartSession
{
    /** @var list<string> */
    public static array $called = [];

    public function handle($request, Closure $next)
    {
        static::$called[] = 'handle';

        return parent::handle($request, $next);
    }

    protected function startSession(Request $request, $session)
    {
        static::$called[] = 'startSession';

        return parent::startSession($request, $session);
    }

    protected function saveSession($request)
    {
        static::$called[] = 'saveSession';

        parent::saveSession($request);
    }
}

/**
 * Another package's session middleware.
 */
class VendorStartSession extends StartSession {}

/**
 * An app's own session middleware, extending another package's, with
 * Keyring's trait.
 */
class AppTraitStartSession extends VendorStartSession
{
    use SkipsReplacedSessions;
}

/**
 * A session middleware that uses Keyring's trait, then hides its handle().
 */
class OwnHandleStartSession extends VendorStartSession
{
    use SkipsReplacedSessions;

    public function handle($request, Closure $next)
    {
        return $next($request);
    }
}

/**
 * A session middleware that uses Keyring's trait, then saves every session.
 */
class OwnShouldSaveStartSession extends VendorStartSession
{
    use SkipsReplacedSessions;

    protected function shouldSave(Request $request): bool
    {
        return $request->hasSession();
    }
}

/**
 * A session middleware that uses Keyring's trait, then handles the stateful
 * request its own way.
 */
class OwnStatefulStartSession extends VendorStartSession
{
    use SkipsReplacedSessions;

    public static int $handled = 0;

    protected function handleStatefulRequest(Request $request, $session, Closure $next)
    {
        static::$handled++;

        return parent::handleStatefulRequest($request, $session, $next);
    }
}

/**
 * A session middleware that uses Keyring's trait, then takes cookies off
 * its own way.
 */
class OwnRemoveCookiesStartSession extends VendorStartSession
{
    use SkipsReplacedSessions;

    protected function removeCookies(Response $response): void {}
}

/**
 * Another package's session middleware that handles the stateful request
 * its own way, calling Laravel's.
 */
class StatefulVendorStartSession extends StartSession
{
    public static int $handled = 0;

    protected function handleStatefulRequest(Request $request, $session, Closure $next)
    {
        static::$handled++;

        return parent::handleStatefulRequest($request, $session, $next);
    }
}

/**
 * Keyring's trait over another package's handleStatefulRequest().
 */
class StatefulAboveStartSession extends StatefulVendorStartSession
{
    use SkipsReplacedSessions;
}

/**
 * Below a class that uses Keyring's trait, its own handleStatefulRequest().
 */
class StatefulBelowStartSession extends AppTraitStartSession
{
    public static int $handled = 0;

    protected function handleStatefulRequest(Request $request, $session, Closure $next)
    {
        static::$handled++;

        return parent::handleStatefulRequest($request, $session, $next);
    }
}

/**
 * Another package's session middleware with a removeCookies() of its own,
 * which Keyring's trait wins over.
 */
class RemoveCookiesVendorStartSession extends StartSession
{
    protected function removeCookies(Response $response): void {}
}

/**
 * Keyring's trait over another package's removeCookies().
 */
class RemoveCookiesAboveStartSession extends RemoveCookiesVendorStartSession
{
    use SkipsReplacedSessions;
}

/**
 * Below a class that uses Keyring's trait, its own removeCookies().
 */
class RemoveCookiesBelowStartSession extends AppTraitStartSession
{
    public static int $removed = 0;

    protected function removeCookies(Response $response, ?Request $request = null): void
    {
        static::$removed++;

        parent::removeCookies($response, $request);
    }
}

/**
 * Below a class that uses Keyring's trait, an override that calls it.
 */
class AppTraitChildStartSession extends AppTraitStartSession
{
    /** @var list<string> */
    public static array $saved = [];

    protected function saveSession($request)
    {
        static::$saved[] = $request->path();

        parent::saveSession($request);
    }
}

/**
 * Keyring's sessions, with a registry that fails as a session moves to a
 * new record.
 */
class SessionsWithBrokenRegistry extends Sessions
{
    public function reregister(Request $request, array $changes = []): bool
    {
        throw new RuntimeException('The registry is down.');
    }
}

/**
 * Keyring's sessions, failing to remember the session ID a rotation is
 * about to replace.
 */
class SessionsWithFailingReplacing extends Sessions
{
    protected function replacing(Request $request): void
    {
        throw new RuntimeException('The store is down.');
    }
}

/**
 * Keyring's sessions, running something once just before the next
 * rotation: after a change has signed out the other sessions, and before
 * it gives this one its new record.
 */
class SessionsRunningFirst extends Sessions
{
    public static ?Closure $beforeRotating = null;

    public function rotate(Request $request): void
    {
        if (($before = static::$beforeRotating) !== null) {
            static::$beforeRotating = null;
            $before();
        }

        parent::rotate($request);
    }
}
