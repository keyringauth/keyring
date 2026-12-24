<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Keyring\Enums\Assurance;
use Keyring\Enums\Purpose;
use Keyring\Events\Authenticated;
use Keyring\Events\Confirmed;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\SingleSignOn;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Features;
use Keyring\KeyringServiceProvider;
use Keyring\Login\Attempt;
use Keyring\Models\Authenticator;
use Keyring\Sessions\Sessions;
use Keyring\Testing\FakeIdentityProvider;
use Keyring\Testing\VirtualAuthenticator;
use Keyring\Tests\Fixtures\User;
use Keyring\Tests\TestCase;

beforeEach(function () {
    $this->freezeSecond();
    $this->user = taylor();
});

/**
 * A browser holding these cookies as its scripts left them, unencrypted, and
 * no others.
 *
 * @param  array<string, string>  $cookies
 */
function browserWithLastMethod(array $cookies = []): TestCase
{
    Cookie::flushQueuedCookies();
    Auth::forgetGuards();

    return test()->flushSession()->withCredentials()->withOnlyCookies([])->withUnencryptedCookies($cookies);
}

/**
 * Taylor signs in with their password from that browser.
 */
function signInWithPasswordFrom(TestCase $browser): TestResponse
{
    return $browser->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
}

/**
 * The last login method cookie the response set, as the browser gets it.
 */
function lastMethodCookie(TestResponse $response, string $name = 'last_login_method'): ?Symfony\Component\HttpFoundation\Cookie
{
    return $response->getCookie($name, decrypt: false);
}

describe('remembering the method', function () {
    it('remembers a password sign in in a cookie the page can read', function () {
        $response = signInWithPasswordFrom(browserWithLastMethod())->assertRedirect('/dashboard');

        $cookie = lastMethodCookie($response);

        expect($cookie->getValue())->toBe('password')
            ->and($cookie->isHttpOnly())->toBeFalse()
            ->and($cookie->getSameSite())->toBe('lax')
            ->and($cookie->getExpiresTime())->toBe(now()->addDays(30)->getTimestamp());
    });

    it('keeps it from scripts when http_only is on', function () {
        config(['keyring.last_login_method.http_only' => true]);

        expect(lastMethodCookie(signInWithPasswordFrom(browserWithLastMethod()))->isHttpOnly())->toBeTrue();
    });

    it('keeps it for cookie_lifetime', function () {
        config(['keyring.last_login_method.cookie_lifetime' => '7d']);

        expect(lastMethodCookie(signInWithPasswordFrom(browserWithLastMethod()))->getExpiresTime())->toBe(now()->addDays(7)->getTimestamp());
    });

    it('names it with the __Host- prefix over HTTPS', function () {
        config(['app.url' => 'https://app.example.com']);

        $response = signInWithPasswordFrom(browserWithLastMethod());

        expect(lastMethodCookie($response, '__Host-last_login_method')->getValue())->toBe('password')
            ->and(lastMethodCookie($response))->toBeNull();
    });

    it('leaves a cookie the app named itself unencrypted too', function () {
        config(['keyring.last_login_method.cookie' => 'signed_in_with']);
        new KeyringServiceProvider(app())->boot();

        $response = signInWithPasswordFrom(browserWithLastMethod());

        expect(lastMethodCookie($response, 'signed_in_with')->getValue())->toBe('password');
        browserWithLastMethod(['signed_in_with' => 'password'])->getJson('/login')->assertJsonPath('props.lastLoginMethod', 'password');
    });

    it('remembers a passkey sign in by the factor key', function () {
        Keyring::factors([Password::class, WebAuthn::passkeys()]);
        $key = new VirtualAuthenticator;

        $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
        $options = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->json('enrollment.options');
        $this->postJson(route('keyring.authenticators.confirm', 'passkey'), ['credential' => $key->register($options)])->assertOk();
        $this->post('/logout');

        $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
        $response = $this->post(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)])->assertRedirect('/dashboard');

        expect(lastMethodCookie($response)->getValue())->toBe('passkey');
    });

    it('remembers a single sign-on by its provider', function () {
        Http::preventStrayRequests();
        Keyring::factors([Password::class, SingleSignOn::class]);
        $idp = new FakeIdentityProvider()->register('fake');
        reloadRoutes();
        Authenticator::factory()->sso('fake', '248289761001')->for($this->user, 'authenticatable')->create();

        $url = $this->get(route('keyring.sso.redirect', 'fake'))->assertRedirect()->headers->get('Location');
        $response = $this->get($idp->signIn(['sub' => '248289761001'])->approve($url))->assertRedirect('/dashboard');

        expect(lastMethodCookie($response)->getValue())->toBe('sso:fake');
    });

    it('remembers a single sign-on by its provider once the second factor is proved, a request later', function () {
        Http::preventStrayRequests();
        Keyring::factors([Password::class, SingleSignOn::class, Totp::class, RecoveryCodes::class]);
        $idp = new FakeIdentityProvider()->register('fake');
        reloadRoutes();
        Authenticator::factory()->sso('fake', '248289761001')->for($this->user, 'authenticatable')->create();
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();

        $url = $this->get(route('keyring.sso.redirect', 'fake'))->assertRedirect()->headers->get('Location');
        $first = $this->get($idp->signIn(['sub' => '248289761001'])->approve($url))->assertRedirect(route('keyring.login.challenge'));
        $second = $this->post(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertRedirect('/dashboard');

        expect(lastMethodCookie($first))->toBeNull()
            ->and(lastMethodCookie($second)->getValue())->toBe('sso:fake');
    });

    it('remembers the first factor, once the second is proved too', function () {
        Keyring::factors([Password::class, Totp::class, RecoveryCodes::class]);
        $totp = Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();

        $first = signInWithPasswordFrom(browserWithLastMethod())->assertRedirect(route('keyring.login.challenge'));
        $second = $this->post(route('keyring.login.verify', 'totp'), ['code' => totpCode($totp->secret)])->assertRedirect('/dashboard');

        expect(lastMethodCookie($first))->toBeNull()
            ->and(lastMethodCookie($second)->getValue())->toBe('password');
    });

    it('remembers nothing for a wrong password', function () {
        $response = browserWithLastMethod()->post('/login', ['email' => 'taylor@example.com', 'password' => 'wrong']);

        expect(lastMethodCookie($response))->toBeNull();
    });

    it('remembers nothing for a step-up', function () {
        Event::fake([Confirmed::class]);
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());
        $this->postJson(route('keyring.authenticators.store', 'totp'))->assertStatus(423);

        $response = $this->post(route('keyring.confirm.verify', 'password'), ['password' => 'password']);

        Event::assertDispatched(Confirmed::class);
        expect(lastMethodCookie($response))->toBeNull();
    });

    it('remembers nothing for linking an account at a provider', function () {
        Http::preventStrayRequests();
        Keyring::factors([Password::class, SingleSignOn::class]);
        $idp = new FakeIdentityProvider()->register('fake');
        reloadRoutes();
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1);

        $url = $this->postJson(route('keyring.authenticators.store', 'sso'), ['provider' => 'fake', 'password' => 'password'])->json('enrollment.url');
        $response = $this->get($idp->approve($url))->assertSessionHas('status', 'authenticator-added');

        expect(lastMethodCookie($response))->toBeNull();
    });

    it('remembers nothing for impersonating someone', function () {
        $admin = taylor(['email' => 'admin@example.com']);
        Keyring::allowImpersonationWhen(fn () => true);
        $this->actingAs($admin)->verifiedWith(Authenticator::factory()->totp()->established()->for($admin, 'authenticatable')->create());

        $response = $this->post(route('keyring.impersonation.store', $this->user->getKey()))->assertSessionHas('status', 'impersonation-started');

        expect(Keyring::impersonating())->toBeTrue()
            ->and(lastMethodCookie($response))->toBeNull();
    });

    it('remembers nothing when "remember me" signs someone back in', function () {
        Route::middleware(['web', 'auth'])->get('/home', fn () => 'home');
        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password', 'remember' => true]);
        $user = $this->user->fresh();
        $remembered = [
            Auth::guard()->getRecallerName() => $user->id.'|'.$user->remember_token.'|'.$user->password,
            'remembered_session' => session(Sessions::KEY),
        ];
        $this->flushSession();
        Auth::forgetGuards();
        Cookie::flushQueuedCookies();

        $response = $this->withCookies($remembered)->get('/home')->assertOk();

        expect(lastMethodCookie($response))->toBeNull();
    });

    it('remembers the password a new user chose when registration signs them in', function () {
        revealTakenAddresses();

        $response = browserWithLastMethod()->post('/register', [
            'name' => 'Abigail',
            'email' => 'abigail@example.com',
            'password' => 'correct horse battery staple',
            'password_confirmation' => 'correct horse battery staple',
        ]);

        expect(lastMethodCookie($response)->getValue())->toBe('password');
    });

    it('still signs in when the cookie can\'t be set, and reports why', function () {
        Exceptions::fake();
        config(['keyring.last_login_method.cookie' => '']);

        signInWithPasswordFrom(browserWithLastMethod())->assertRedirect('/dashboard');

        $this->assertAuthenticatedAs($this->user);
        Exceptions::assertReported(InvalidArgumentException::class);
    });

    it('remembers nothing for a sign in that proved nothing', function () {
        Exceptions::fake();
        Route::middleware('web')->get('/signed-in', function () {
            Authenticated::dispatch($this->user, Attempt::start(Purpose::Login, $this->user));

            return response()->noContent();
        });

        expect(lastMethodCookie(browserWithLastMethod()->get('/signed-in')->assertNoContent()))->toBeNull();
        Exceptions::assertNothingReported();
    });

    it('remembers nothing with the feature off', function () {
        withFeatures(array_values(array_diff(Features::all(), [Features::lastLoginMethod()])));

        expect(lastMethodCookie(signInWithPasswordFrom(browserWithLastMethod())))->toBeNull();
    });
});

describe('asking the app first', function () {
    it('asks with the request, the user and the method', function () {
        $asked = [];
        Keyring::rememberLastLoginMethodWhen(function (Request $request, User $user, string $method) use (&$asked) {
            $asked = [$request->path(), $user->email, $method];

            return true;
        });

        $response = signInWithPasswordFrom(browserWithLastMethod());

        expect($asked)->toBe(['login', 'taylor@example.com', 'password'])
            ->and(lastMethodCookie($response)->getValue())->toBe('password');
    });

    it('sets nothing when the app says no, and takes back the one the browser had', function () {
        Keyring::rememberLastLoginMethodWhen(fn () => false);

        $response = signInWithPasswordFrom(browserWithLastMethod(['last_login_method' => 'passkey']))->assertRedirect('/dashboard');

        expect(lastMethodCookie($response)->getValue())->toBe('')
            ->and(lastMethodCookie($response)->getExpiresTime())->toBeLessThan(now()->getTimestamp());
    });

    it('counts a callback that throws as a no, reports it, and still signs in', function () {
        Exceptions::fake();
        Keyring::rememberLastLoginMethodWhen(fn () => throw new RuntimeException('No consent store.'));

        $response = signInWithPasswordFrom(browserWithLastMethod())->assertRedirect('/dashboard');

        $this->assertAuthenticatedAs($this->user);
        expect(lastMethodCookie($response))->toBeNull();
        Exceptions::assertReported(fn (RuntimeException $e) => $e->getMessage() === 'No consent store.');
    });
});

describe('reading it back', function () {
    it('gives the login page the method the browser last used', function () {
        browserWithLastMethod(['last_login_method' => 'passkey'])->getJson('/login')
            ->assertOk()
            ->assertJsonPath('props.lastLoginMethod', 'passkey');
    });

    it('reads only the prefixed cookie over HTTPS, not one another subdomain could have set', function () {
        config(['app.url' => 'https://app.example.com']);

        browserWithLastMethod(['last_login_method' => 'passkey'])->getJson('/login')->assertJsonPath('props.lastLoginMethod', null);
        browserWithLastMethod(['__Host-last_login_method' => 'passkey'])->getJson('/login')->assertJsonPath('props.lastLoginMethod', 'passkey');
    });

    it('gives null when the browser has none', function () {
        browserWithLastMethod()->getJson('/login')->assertOk()->assertJsonPath('props.lastLoginMethod', null);
    });

    it('gives null for a method that is not offered', function (string $value) {
        browserWithLastMethod(['last_login_method' => $value])->getJson('/login')->assertJsonPath('props.lastLoginMethod', null);
    })->with([
        'unknown factor' => 'nope',
        'factor that cannot start a sign in' => 'totp',
        'provider that is not configured' => 'sso:gone',
        'provider with nothing after the colon' => 'sso:',
        'single sign-on without a provider' => 'sso',
        'markup' => '<script>alert(1)</script>',
    ]);

    it('gives null for a provider the page leaves off because it cannot be built', function () {
        Exceptions::fake();
        Keyring::factors([Password::class, SingleSignOn::class]);
        new FakeIdentityProvider()->register('fake');
        config(['keyring.sso.providers.broken' => ['driver' => 'nope']]);
        reloadRoutes();

        browserWithLastMethod(['last_login_method' => 'sso:broken'])->getJson('/login')
            ->assertJsonPath('props.providers.0.name', 'fake')
            ->assertJsonCount(1, 'props.providers')
            ->assertJsonPath('props.lastLoginMethod', null);
    });

    it('gives a provider that is still configured', function () {
        Keyring::factors([Password::class, SingleSignOn::class]);
        new FakeIdentityProvider()->register('fake');
        reloadRoutes();

        browserWithLastMethod(['last_login_method' => 'sso:fake'])->getJson('/login')->assertJsonPath('props.lastLoginMethod', 'sso:fake');
    });

    it('leaves the prop out with the feature off', function () {
        withFeatures(array_values(array_diff(Features::all(), [Features::lastLoginMethod()])));

        expect(browserWithLastMethod(['last_login_method' => 'passkey'])->getJson('/login')->json('props'))->not->toHaveKey('lastLoginMethod');
    });

    it('reads nothing from the app\'s own code with the feature off', function () {
        withFeatures(array_values(array_diff(Features::all(), [Features::lastLoginMethod()])));
        Route::middleware('web')->get('/last-method', fn (Request $request) => ['method' => Keyring::lastLoginMethod($request)]);

        browserWithLastMethod(['last_login_method' => 'password'])->getJson('/last-method')->assertExactJson(['method' => null]);
    });

    it('reads and forgets it from the app\'s own code', function () {
        Route::middleware('web')->get('/last-method', fn (Request $request) => ['method' => Keyring::lastLoginMethod($request)]);
        Route::middleware('web')->delete('/last-method', function (Request $request) {
            Keyring::forgetLastLoginMethod($request);

            return response()->noContent();
        });

        browserWithLastMethod(['last_login_method' => 'password'])->getJson('/last-method')->assertExactJson(['method' => 'password']);

        $response = browserWithLastMethod(['last_login_method' => 'password'])->delete('/last-method');

        expect(lastMethodCookie($response)->getExpiresTime())->toBeLessThan(now()->getTimestamp());
    });
});
