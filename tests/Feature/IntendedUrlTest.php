<?php

declare(strict_types=1);

use Illuminate\Http\Request;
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
        ->assertExactJson(['status' => 'authenticated', 'redirect' => url('/dashboard')])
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

it('signs in to a path with a control character, on this site', function () {
    $this->withSession(['url.intended' => "/\t/evil.example"]);

    $location = $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])->headers->get('Location');

    expect($location)->toStartWith('http://localhost/');
});

it('forgets a value that is not a string when it is read without being pulled', function () {
    $this->withSession(['url.intended' => ['https://evil.example/phish']]);

    $request = Request::create('/');
    $request->setLaravelSession(app('session.store'));

    expect(Url::intended($request))->toBeNull()
        ->and($request->session()->has('url.intended'))->toBeFalse();
});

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
