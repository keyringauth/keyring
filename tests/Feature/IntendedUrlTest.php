<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Routing\RouteCollection;
use Illuminate\Support\Facades\Route;
use Keyring\Facades\Keyring;
use Keyring\Support\Url;
use Keyring\Tests\Fixtures\User;

// Where a sign in or verified address goes on to: the page url.intended
// holds, only when it's on this site. Laravel keeps any Referer there when a
// guest is stopped on a request that isn't a plain page visit, such as a
// HEAD, which CSRF protection lets through.

// Each still another site once Laravel's url()->previous() has made it a
// full URL.
dataset('foreign referers', [
    'another site' => 'https://evil.example/phish',
    'protocol-relative' => '//evil.example/phish',
    'userinfo before another host' => 'http://localhost@evil.example/phish',
    'a lookalike host' => 'http://localhost.evil.example/phish',
    'another scheme' => 'https://localhost/settings',
    'another port' => 'http://localhost:8080/settings',
    'a fragment right after the host' => 'http://localhost#@evil.example/',
    'javascript with a newline' => 'javascript://x/%0aalert(1)',
]);

// As an app or a package could leave them in the session itself.
dataset('foreign intended urls', [
    'another site' => 'https://evil.example/phish',
    'protocol-relative' => '//evil.example/phish',
    'a backslash for the slashes' => '\\\\evil.example/phish',
    'a slash then a backslash' => '/\\evil.example/phish',
    'backslashes after the scheme' => 'http:\\\\evil.example/phish',
    'javascript' => 'javascript:alert(document.cookie)',
    'userinfo before another host' => 'http://localhost@evil.example/phish',
    'a backslash before userinfo' => 'http://localhost\\@evil.example/phish',
    'a lookalike host' => 'http://localhost.evil.example/phish',
    'another scheme' => 'https://localhost/settings',
    'another port' => 'http://localhost:8080/settings',
    'a fragment right after the host' => 'http://localhost#@evil.example/',
    'not a string' => [['https://evil.example/phish']],
]);

/**
 * A guest's HEAD request to a page behind auth, which sends them to sign in
 * and leaves url.intended behind.
 */
function stopGuestWithReferer(string $referer): void
{
    test()->call('HEAD', '/user/sessions', server: ['HTTP_REFERER' => $referer])->assertRedirect('/login');

    expect(session('url.intended'))->toBeString();
}

/**
 * A request to the URL with the test's session, as a response of an app's
 * own would get it.
 */
function requestWithSession(string $url = 'http://localhost/'): Request
{
    $request = Request::create($url);
    $request->setLaravelSession(app('session.store'));

    return $request;
}

/**
 * Keyring's routes on a host of their own, sharing the session with the
 * app's pages on another: /billing for the signed in, /account for a fresh
 * verification. Emailed links start on Keyring's host, as they must for
 * its routes to answer them.
 */
function routesOnTheirOwnHost(): void
{
    config(['keyring.domain' => 'auth.example.test', 'app.url' => 'http://app.example.test']);
    Keyring::linkRootUsing(fn () => 'http://auth.example.test');

    app('router')->setRoutes(new RouteCollection);
    Route::domain('auth.example.test')->group(fn () => Keyring::routes());
    Route::domain('app.example.test')->middleware(['web', 'auth'])->get('/billing', fn () => 'billing');
    Route::domain('app.example.test')->middleware(['web', 'auth', 'keyring.fresh:15m'])->get('/account', fn () => 'account');
    app('router')->getRoutes()->refreshNameLookups();
}

beforeEach(function () {
    taylor();
});

it('signs in to home, not the site a guest request named as its referer', function (string $referer) {
    stopGuestWithReferer($referer);

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertRedirect('/dashboard')
        ->assertSessionMissing('url.intended');
})->with('foreign referers');

it('answers a json sign in with home, not the site a guest request named as its referer', function (string $referer) {
    stopGuestWithReferer($referer);

    $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertOk()
        ->assertExactJson(['status' => 'authenticated', 'redirect' => url('/dashboard'), 'alerts' => []])
        ->assertSessionMissing('url.intended');
})->with('foreign referers');

it('keeps a referer on this site', function () {
    stopGuestWithReferer('http://localhost/settings?tab=keys');

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertRedirect('http://localhost/settings?tab=keys');
});

it('keeps a referer on this site for a json sign in', function () {
    stopGuestWithReferer('http://localhost/settings');

    $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertJsonPath('redirect', 'http://localhost/settings');
});

it('keeps a backslash referer on this site, which Laravel makes a path of it', function (string $referer) {
    // url()->previous() makes these full URLs on this site, so they're
    // only odd paths here.
    stopGuestWithReferer($referer);

    $location = $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->headers->get('Location');

    expect($location)->toStartWith('http://localhost/');
})->with(['/\\evil.example/phish', 'javascript:alert(document.cookie)']);

it('signs in to home, not a page on another site left in url.intended', function (mixed $url) {
    $this->withSession(['url.intended' => $url]);

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertRedirect('/dashboard')
        ->assertSessionMissing('url.intended');
})->with('foreign intended urls');

it('answers a json sign in with home, not a page on another site left in url.intended', function (mixed $url) {
    $this->withSession(['url.intended' => $url]);

    $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertJsonPath('redirect', url('/dashboard'))
        ->assertSessionMissing('url.intended');
})->with('foreign intended urls');

it('signs in to a path the app left in url.intended, on this site', function () {
    $this->withSession(['url.intended' => '/billing?plan=pro']);

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertRedirect('http://localhost/billing?plan=pro')
        ->assertSessionMissing('url.intended');
});

it('signs in to home, not a value with a control character', function (string $url) {
    $this->withSession(['url.intended' => $url]);

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertRedirect('/dashboard')
        ->assertSessionMissing('url.intended');
})->with(["/\t/evil.example", "/billing\r\nSet-Cookie: a=b", "/bill\ning", "/a\x00b", "/a\x1fb", "/a\x7fb", "http://localhost/a\tb"]);

it('signs in to a path the app left without its leading slash, as laravel does', function (string $path, string $url) {
    redirect()->setIntendedUrl($path);

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertRedirect($url);
})->with([
    'a page' => ['billing', 'http://localhost/billing'],
    'a page and a query' => ['billing/plans?compare=a:b', 'http://localhost/billing/plans?compare=a:b'],
    'a dot in the first part' => ['evil.example/phish', 'http://localhost/evil.example/phish'],
]);

it('signs in to home, not a path without its leading slash that could be a scheme', function (string $url) {
    redirect()->setIntendedUrl($url);

    $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->assertRedirect('/dashboard');
})->with(['evil.example:443/phish', 'mailto:taylor@example.com', '?tab=keys', '#top', '']);

it('confirms to home, not a page on another site left in url.intended', function (mixed $url) {
    Route::middleware(['web', 'auth', 'keyring.fresh:15m'])->get('/account', fn () => 'account');
    $this->actingAs(User::sole())->get('/account')->assertRedirect(route('keyring.confirm.challenge'));
    session()->put('url.intended', $url);

    $this->inertia()->get(route('keyring.confirm.challenge'))->assertOk();
    $this->post(route('keyring.confirm.verify', 'password'), ['password' => 'password'])
        ->assertRedirect('/dashboard')
        ->assertSessionMissing('url.intended');
})->with('foreign intended urls');

it('keeps a page on this site with only a query after the host', function () {
    $this->withSession(['url.intended' => 'http://localhost?tab=keys']);

    $this->postJson('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertJsonPath('redirect', 'http://localhost?tab=keys');
});

describe('a verified address', function () {
    it('goes on to home, not a page on another site left in url.intended', function (mixed $url) {
        $this->actingAs(User::sole())->withSession(['url.intended' => $url]);

        $this->get('/email/verify')->assertRedirect('/dashboard')->assertSessionMissing('url.intended');
    })->with('foreign intended urls');

    it('answers json with home, not a page on another site left in url.intended', function (string $referer) {
        stopGuestWithReferer($referer);
        $this->actingAs(User::sole());

        $this->getJson('/email/verify')
            ->assertJsonPath('status', 'email-verified')
            ->assertJsonPath('redirect', url('/dashboard'))
            ->assertSessionMissing('url.intended');
    })->with('foreign referers');

    it('goes on to a page on this site', function () {
        $this->actingAs(User::sole())->withSession(['url.intended' => 'http://localhost/settings']);

        $this->getJson('/email/verify')->assertJsonPath('redirect', 'http://localhost/settings');
    });
});

describe('reading url.intended in a response of your own', function () {
    it('gives the page on this site, a path as a full URL, and leaves the session alone', function () {
        session()->put('url.intended', '/billing');

        expect(Url::intended(requestWithSession()))->toBe('http://localhost/billing')
            ->and(session('url.intended'))->toBe('/billing');
    });

    it('gives null for a page on another site and leaves the session alone', function (mixed $url) {
        session()->put('url.intended', $url);

        expect(Url::intended(requestWithSession()))->toBeNull()
            ->and(session('url.intended'))->toBe($url);
    })->with('foreign intended urls');

    it('pulls the page on this site', function () {
        session()->put('url.intended', 'http://localhost/settings');

        expect(Url::pullIntended(requestWithSession()))->toBe('http://localhost/settings')
            ->and(session()->has('url.intended'))->toBeFalse();
    });

    it('pulls a page on another site and gives null', function (mixed $url) {
        session()->put('url.intended', $url);

        expect(Url::pullIntended(requestWithSession()))->toBeNull()
            ->and(session()->has('url.intended'))->toBeFalse();
    })->with('foreign intended urls');

    it('redirects to the page on this site, as redirect()->intended() would', function () {
        session()->put('url.intended', '/billing');

        expect(Url::redirectToIntended(requestWithSession(), '/welcome-back')->getTargetUrl())->toBe('http://localhost/billing')
            ->and(session()->has('url.intended'))->toBeFalse();
    });

    it('redirects to the default instead of a page on another site', function () {
        session()->put('url.intended', 'https://evil.example/phish');

        expect(Url::redirectToIntended(requestWithSession(), '/welcome-back')->getTargetUrl())->toBe('http://localhost/welcome-back')
            ->and(Url::redirectToIntended(requestWithSession())->getTargetUrl())->toBe('http://localhost');
    });

    it('gives null without a session, and redirects to the default', function () {
        $request = Request::create('/');

        expect(Url::intended($request))->toBeNull()
            ->and(Url::pullIntended($request))->toBeNull()
            ->and(Url::redirectToIntended($request, '/welcome-back')->getTargetUrl())->toBe('http://localhost/welcome-back');
    });
});

describe("the app's own origins", function () {
    it('counts APP_URL, written in any case and with its default port', function () {
        config(['app.url' => 'HTTPS://App.Example.test:443/']);

        expect(Url::isOwnOrigin(Request::create('http://localhost/'), 'https://app.example.test/billing'))->toBeTrue()
            ->and(Url::isOwnOrigin(Request::create('http://localhost/'), 'https://app.example.test.evil.example/'))->toBeFalse();
    });

    it("counts APP_URL's port when it isn't the default", function () {
        config(['app.url' => 'http://app.example.test:8000']);

        expect(Url::isOwnOrigin(Request::create('http://localhost/'), 'http://app.example.test:8000/billing'))->toBeTrue()
            ->and(Url::isOwnOrigin(Request::create('http://localhost/'), 'http://app.example.test/billing'))->toBeFalse();
    });

    it('counts nothing for an APP_URL without a scheme', function () {
        config(['app.url' => 'app.example.test']);

        expect(Url::isOwnOrigin(Request::create('http://localhost/'), 'http://app.example.test/billing'))->toBeFalse();
    });

    it("counts the host keyring's routes are on, with the request's scheme and port", function () {
        config(['keyring.domain' => 'https://auth.example.test']);

        expect(Url::isOwnOrigin(Request::create('http://app.example.test:8000/'), 'http://auth.example.test:8000/confirm'))->toBeTrue()
            ->and(Url::isOwnOrigin(Request::create('http://app.example.test:8000/'), 'https://auth.example.test/confirm'))->toBeFalse();
    });

    it('counts no host for a domain that is not a plain host', function (string $domain) {
        config(['keyring.domain' => $domain]);

        expect(Url::isOwnOrigin(Request::create('http://app.example.test/'), 'http://evil.example/'))->toBeFalse()
            ->and(Url::isOwnOrigin(Request::create('http://app.example.test/'), 'http://https/'))->toBeFalse()
            ->and(Url::isOwnOrigin(Request::create('http://app.example.test/'), 'http://auth.example.com/'))->toBeFalse();
    })->with([
        'userinfo' => 'auth.example.com@evil.example',
        'fragment' => 'evil.example#',
        'upper case scheme with userinfo' => 'HTTPS://auth.example.com@evil.example',
        'other scheme' => 'ftp://auth.example.com',
        'a path' => 'auth.example.com/x',
        'a query' => 'auth.example.com?x',
        'a space' => 'auth.example.com evil.example',
        'a backslash' => 'auth.example.com\\evil.example',
        'a leading dot' => '.auth.example.com',
        'a trailing hyphen' => 'auth-.example.com',
    ]);

    it('counts the host of a domain written with an upper case scheme or a port', function (string $domain) {
        config(['keyring.domain' => $domain]);

        expect(Url::isOwnOrigin(Request::create('http://app.example.test/'), 'http://auth.example.com/confirm'))->toBeTrue();
    })->with(['HTTPS://Auth.Example.com', 'auth.example.com:8443']);

    it('counts no host for a domain with parameters', function () {
        config(['keyring.domain' => '{tenant}.example.test']);

        expect(Url::isOwnOrigin(Request::create('http://app.example.test/'), 'http://{tenant}.example.test/'))->toBeFalse();
    });

    it("doesn't count the link root, which can be a frontend's", function () {
        Keyring::linkRootUsing(fn () => 'https://app.example.test/account/');

        expect(Url::isOwnOrigin(Request::create('http://localhost/'), 'https://app.example.test/billing'))->toBeFalse();
    });
});

describe("keyring's routes on a host of their own", function () {
    beforeEach(function () {
        routesOnTheirOwnHost();
    });

    it('signs in to the page on the app\'s host the guest was stopped on', function () {
        $this->get('http://app.example.test/billing')->assertRedirect('http://auth.example.test/login');

        $this->post('http://auth.example.test/login', ['email' => 'taylor@example.com', 'password' => 'password'])
            ->assertRedirect('http://app.example.test/billing');
    });

    it('confirms back to the page on the app\'s host that asked for it', function () {
        $this->actingAs(User::sole())->get('http://app.example.test/account')->assertRedirect('http://auth.example.test/confirm');

        $this->inertia()->get('http://auth.example.test/confirm')->assertOk();
        $this->post('http://auth.example.test/confirm/password', ['password' => 'password'])
            ->assertRedirect('http://app.example.test/account');
    });

    it('still signs in to home, not a page on another site', function (string $referer) {
        $this->call('HEAD', 'http://app.example.test/billing', server: ['HTTP_REFERER' => $referer])->assertRedirect('http://auth.example.test/login');

        $this->post('http://auth.example.test/login', ['email' => 'taylor@example.com', 'password' => 'password'])
            ->assertRedirect('http://auth.example.test/dashboard')
            ->assertSessionMissing('url.intended');
    })->with([
        'another site' => 'https://evil.example/phish',
        'a sibling subdomain' => 'http://evil.example.test/phish',
        'a lookalike of the app' => 'http://app.example.test.evil.example/phish',
    ]);
});
