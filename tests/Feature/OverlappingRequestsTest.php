<?php

declare(strict_types=1);

use Illuminate\Cache\Events\KeyWritten;
use Illuminate\Cache\Events\RetrievingKey;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Cookie\Middleware\AddQueuedCookiesToResponse;
use Illuminate\Cookie\Middleware\EncryptCookies;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Http\Request;
use Illuminate\Pipeline\Pipeline;
use Illuminate\Session\CookieSessionHandler;
use Illuminate\Session\FileSessionHandler;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\URL;
use Illuminate\Testing\TestResponse;
use Keyring\Http\Middleware\SkipReplacedSessionCookie;
use Keyring\Http\Middleware\SkipReplacedSessionSave;
use Keyring\KeyringServiceProvider;
use Keyring\Models\Authenticator;
use Keyring\Sessions\ReplacedSessions;
use Keyring\Testing\VirtualAuthenticator;
use Keyring\Tests\Fixtures\User;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\LogRecord;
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
    Route::middleware('web')->get('/flashed', fn () => session('errors')?->has('email') ? 'errors' : 'none');

    $this->user = taylor();
    $this->jar = [];
});

afterEach(function () {
    if (property_exists($this, 'files') && $this->files !== null) {
        File::deleteDirectory($this->files);
    }
});

/**
 * Keep sessions where this driver keeps them.
 */
function useSessionDriver(string $driver): string
{
    match ($driver) {
        'database' => Schema::create('sessions', function (Blueprint $table) {
            $table->string('id')->primary();
            $table->foreignId('user_id')->nullable()->index();
            $table->string('ip_address', 45)->nullable();
            $table->text('user_agent')->nullable();
            $table->longText('payload');
            $table->integer('last_activity')->index();
        }),
        'file' => File::ensureDirectoryExists(test()->files = sys_get_temp_dir().'/keyring-sessions-'.bin2hex(random_bytes(6))),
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
]);

// The drivers that keep the session on the server, where a replaced one is
// destroyed and reads back empty.
dataset('server session drivers', [
    'database' => fn () => useSessionDriver('database'),
    'file' => fn () => useSessionDriver('file'),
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
function fromBrowser(array $jar, string $method, string $uri, array $data = [], bool $json = true): TestResponse
{
    asNewProcess();

    $client = test()->withOnlyCookies($jar)->withCredentials();

    return $json ? $client->json($method, $uri, $data) : $client->call($method, $uri, $data);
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
 * saved: the two at once, as they would be without the session lock.
 */
function whileRunning(string $name, Closure $other): void
{
    $route = Route::getRoutes()->getByName($name)->block(null, null);
    $route->action['middleware'][] = function ($request, $next) use ($other) {
        $response = $next($request);

        test()->meanwhile = meanwhile($other);

        return $response;
    };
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
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'GET', '/billing')->assertStatus(423));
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

describe('a browser still holding a replaced ID, after the requests sent alongside', function () {
    // The browser's answer to its sign in never came, or a route nothing
    // covers sent the old cookie back. It isn't sent alongside anything any
    // more, so it gets a fresh session, as Laravel would give it.

    it('gets a fresh session that keeps the challenge the passkey options issue', function (string $driver) {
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

        // The cookie driver's copy of the guest session is still in the
        // browser, and is carried on under its own ID, as Laravel would.
        expect($this->jar[sessionCookie()] !== $guest)->toBe($driver !== 'cookie');
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login/passkey', ['credential' => $key->assert($options->json('options'))])->assertOk());
        fromBrowser($this->jar, 'GET', '/home')->assertOk();
    })->with('session drivers');

    it('keeps what a form post flashes', function () {
        openLoginPage();
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        afterRequestsSentAlongside();

        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm(['password' => 'wrong']), json: false)->assertRedirect());

        expect(fromBrowser($this->jar, 'GET', '/flashed')->getContent())->toBe('errors');
    })->with('session drivers');

    it('signs in with the CSRF token of the login page it loads', function () {
        app()->bind(PreventRequestForgery::class, CheckedRequestForgery::class);
        openLoginPage();

        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        // Checked here, unlike in the rest of the suite.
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

    it('keeps a sign in a second press of the button makes', function () {
        openLoginPage();

        // The first press's answer was lost, and the second sent at once.
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk()->assertCookie(sessionCookie()));

        fromBrowser($this->jar, 'GET', '/home')->assertOk();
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
        $options = fromBrowser($this->jar, 'POST', '/user/authenticators/passkey')->assertOk();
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
        $handler = new DestroyWatchingHandler(new FileSessionHandler(new Filesystem, $this->files = sys_get_temp_dir().'/keyring-sessions-'.bin2hex(random_bytes(6)), 120));
        File::ensureDirectoryExists($this->files);
        app('session')->extend('watched', fn () => $handler);
        config(['session.driver' => 'watched']);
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
});

describe('where the two middleware are', function () {
    it('covers an API route whose session starts inside a middleware of its own, as Sanctum\'s does', function () {
        Route::middleware([SkipReplacedSessionCookie::class, StartsItsOwnSession::class, 'auth', SkipReplacedSessionSave::class])->get('/api/polled', fn () => 'polled');
        $log = keepLog();

        openLoginPage();
        $guest = $this->jar[sessionCookie()];

        $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
        $poll = fromBrowser($this->jar, 'GET', '/api/polled')->assertUnauthorized()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');

        $this->jar = arrived(arrived($this->jar, $signIn), $poll);

        expect(sessionKept($guest))->toBeFalse();
        fromBrowser($this->jar, 'GET', '/api/polled')->assertOk();
        expect(warnings($log))->toBe([]);
    })->with('session drivers');

    it('says once in the log when the session has started before them', function () {
        Route::middleware([StartsItsOwnSession::class, SkipReplacedSessionCookie::class, SkipReplacedSessionSave::class])->get('/api/polled', fn () => 'polled');
        $log = keepLog();

        openLoginPage();
        fromBrowser($this->jar, 'GET', '/api/polled')->assertOk();
        fromBrowser($this->jar, 'GET', '/api/polled')->assertOk();

        expect(warnings($log))->toHaveCount(1)
            ->and($log->getRecords()[0]->message)->toContain('SkipReplacedSessionCookie')
            ->and($log->getRecords()[0]->context)->toBe(['route' => 'api/polled']);
    });

    it('says so when the save middleware runs outside the session middleware', function () {
        Route::middleware([SkipReplacedSessionCookie::class, SkipReplacedSessionSave::class, StartsItsOwnSession::class])->get('/api/polled', fn () => 'polled');
        $log = keepLog();

        fromBrowser([], 'GET', '/api/polled')->assertOk();

        expect(warnings($log))->toHaveCount(1)->and(warnings($log)[0])->toContain('SkipReplacedSessionSave');
    });

    it('leaves alone a request with no session at all', function () {
        Route::middleware([SkipReplacedSessionCookie::class, SkipReplacedSessionSave::class])->get('/api/stateless', fn () => 'stateless');
        $log = keepLog();

        fromBrowser([sessionCookie() => 'anything'], 'GET', '/api/stateless')->assertOk();

        expect(warnings($log))->toBe([]);
    });

    it('leaves the session\'s handler alone with the save middleware on its own', function () {
        Route::middleware(['web', SkipReplacedSessionSave::class])->get('/half', fn () => 'half');
        $log = keepLog();

        openLoginPage();
        $guest = $this->jar[sessionCookie()];
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());

        fromBrowser([sessionCookie() => $guest], 'GET', '/half')->assertOk();

        // Under Octane, say: the same session store, and nothing forgotten.
        Auth::forgetGuards();
        $this->withOnlyCookies($this->jar)->withCredentials()->getJson('/user/sessions')->assertOk();
        expect(warnings($log))->toHaveCount(1)->and(warnings($log)[0])->toContain('SkipReplacedSessionSave');
    })->with('session drivers');

    it('puts the session\'s handler back when the request throws', function () {
        Route::middleware(['web', 'auth', SkipReplacedSessionCookie::class, SkipReplacedSessionSave::class])->get('/broken', fn () => throw new RuntimeException('Broken.'));
        useSessionDriver('cookie');
        $key = new VirtualAuthenticator;

        openLoginPage();
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk());
        $options = fromBrowser($this->jar, 'POST', '/user/authenticators/passkey')->assertOk();
        $this->jar = arrived($this->jar, $options);
        $before = $this->jar;
        $this->jar = arrived($this->jar, fromBrowser($this->jar, 'POST', '/user/authenticators/passkey/confirm', ['credential' => $key->register($options->json('enrollment.options'))])->assertOk());

        // The browser's copy of the session from before, still signed in,
        // is saved nowhere from the start, and the route throws.
        $this->withoutExceptionHandling();
        expect(fn () => fromBrowser($before, 'GET', '/broken'))->toThrow(RuntimeException::class, 'Broken.');

        // Under Octane, say: the same session store, and nothing forgotten.
        Auth::forgetGuards();
        $this->withOnlyCookies($this->jar)->withCredentials()->getJson('/user/sessions')->assertOk()->assertCookie(sessionCookie(), $this->jar[sessionCookie()]);
        expect(app('session')->driver()->getHandler())->toBeInstanceOf(CookieSessionHandler::class);
    });

    it('takes the cookies off when the session has no path set', function () {
        config(['session.path' => '']);
        openLoginPage();

        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();

        fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk()->assertCookieMissing(sessionCookie())->assertCookieMissing('XSRF-TOKEN');
    })->with('session drivers');

    it('looks nothing up for a request that sent no session cookie', function () {
        $looked = [];
        Event::listen(RetrievingKey::class, function (RetrievingKey $event) use (&$looked) {
            if (str_starts_with($event->key, 'keyring:replaced-session:')) {
                $looked[] = $event->key;
            }
        });

        fromBrowser([], 'GET', '/login/passkey/options')->assertOk();
        expect($looked)->toBe([]);

        openLoginPage();
        fromBrowser($this->jar, 'GET', '/login/passkey/options')->assertOk();
        expect($looked)->toHaveCount(2);
    });
});

describe('where the replaced IDs are kept', function () {
    it('keeps them hashed, in the rate limiter\'s store', function () {
        config(['cache.stores.limiter' => ['driver' => 'array'], 'cache.limiter' => 'limiter']);
        $written = [];
        Event::listen(KeyWritten::class, function (KeyWritten $event) use (&$written) {
            $written[] = $event->key;
        });

        openLoginPage();
        $guest = $this->jar[sessionCookie()];
        fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();

        $key = 'keyring:replaced-session:'.hash('sha256', $guest);

        expect(Cache::store('limiter')->get($key))->toBe(now()->getTimestamp())
            ->and(Cache::store(config('cache.default'))->has($key))->toBeFalse()
            ->and(array_filter($written, fn (string $key) => str_contains($key, $guest)))->toBe([]);
    });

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

        Exceptions::assertReported(fn (RuntimeException $e) => $e->getMessage() === 'The cache is down.');
    })->with('session drivers');
});

it('covers every web route with overlapping_requests on', function () {
    config(['keyring.sessions.overlapping_requests' => true]);
    (fn () => $this->registerMiddleware())->call(new KeyringServiceProvider($this->app));
    Route::middleware(['web', 'auth'])->get('/polled', fn () => 'polled');

    openLoginPage();
    $guest = $this->jar[sessionCookie()];

    $signIn = fromBrowser($this->jar, 'POST', '/login', passwordForm())->assertOk();
    $poll = fromBrowser($this->jar, 'GET', '/polled')->assertUnauthorized()->assertCookieMissing(sessionCookie());

    $this->jar = arrived(arrived($this->jar, $signIn), $poll);

    expect(sessionKept($guest))->toBeFalse();
    fromBrowser($this->jar, 'GET', '/polled')->assertOk();
})->with('session drivers');

it('leaves the web group alone with overlapping_requests off', function () {
    expect(app('router')->getMiddlewareGroups()['web'])->not->toContain(SkipReplacedSessionCookie::class)->not->toContain(SkipReplacedSessionSave::class);
});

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
 * A middleware that starts the session itself, as Sanctum's does for a
 * stateful API, where Laravel's middleware priority can't see it.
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
 * Notes, for each session it destroys, whether its ID was remembered as
 * replaced by then.
 */
class DestroyWatchingHandler implements SessionHandlerInterface
{
    /** @var array<string, bool> */
    public array $destroyed = [];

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
        return $this->handler->read($id);
    }

    public function write(string $id, string $data): bool
    {
        return $this->handler->write($id, $data);
    }

    public function destroy(string $id): bool
    {
        $this->destroyed[$id] = app(ReplacedSessions::class)->replacedAt($id) !== null;

        return $this->handler->destroy($id);
    }

    public function gc(int $max_lifetime): int|false
    {
        return $this->handler->gc($max_lifetime);
    }
}
