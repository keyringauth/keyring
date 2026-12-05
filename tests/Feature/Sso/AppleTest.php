<?php

declare(strict_types=1);

use Illuminate\Cookie\CookieValuePrefix;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Http\Request;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Keyring\Enums\Assurance;
use Keyring\Enums\SsoFailure;
use Keyring\Enums\SsoFreshness;
use Keyring\Events\ProviderIdentityAccepted;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\SingleSignOn;
use Keyring\Models\Authenticator;
use Keyring\Sso\CallbackBindings;
use Keyring\Sso\Identity;
use Keyring\Sso\Providers\AppleProvider;
use Keyring\Testing\FakeIdentityProvider;
use Keyring\Tests\Fixtures\User;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Symfony\Component\HttpFoundation\Cookie as SymfonyCookie;

const APPLE_SUBJECT = '001234.8f2b1c9e0d7a4b6c.0921';

beforeEach(function () {
    Http::preventStrayRequests();
    Keyring::factors([Password::class, SingleSignOn::class]);

    $this->apple = FakeIdentityProvider::apple()->register('apple');
    reloadRoutes();
    $this->user = taylor();
});

/**
 * The binding cookies a response gave the browser, by name, as the browser
 * holds them.
 *
 * @return array<string, string>
 */
function bindingCookies(TestResponse $response): array
{
    return collect($response->headers->getCookies())
        ->filter(fn (SymfonyCookie $cookie) => str_contains($cookie->getName(), CallbackBindings::COOKIE.'_') && ! $cookie->isCleared())
        ->mapWithKeys(fn (SymfonyCookie $cookie) => [$cookie->getName() => $response->getCookie($cookie->getName())->getValue()])
        ->all();
}

/**
 * Cookies as the browser sends them back: encrypted, as the app gave them.
 *
 * @param  array<string, string>  $cookies
 * @return array<string, string>
 */
function sentCookies(array $cookies): array
{
    return collect($cookies)->mapWithKeys(fn (string $value, string $name) => [
        $name => encrypt(CookieValuePrefix::create($name, app('encrypter')->getKey()).$value, false),
    ])->all();
}

/**
 * Click "Sign in with Apple": Apple's authorization URL, and the binding
 * cookie the browser was given.
 *
 * @return array{string, array<string, string>}
 */
function startAtApple(): array
{
    Cookie::flushQueuedCookies();
    $response = test()->get(route('keyring.sso.redirect', 'apple'))->assertRedirect();

    return [$response->headers->get('Location'), bindingCookies($response)];
}

/**
 * Apple posting back what approve() or deny() gave, from a browser holding
 * these binding cookies and no others.
 *
 * @param  array<string, string>  $cookies
 */
function postFromApple(string $callback, array $cookies): TestResponse
{
    parse_str((string) parse_url($callback, PHP_URL_QUERY), $fields);
    Cookie::flushQueuedCookies();

    return test()->call('POST', Str::before($callback, '?'), $fields, sentCookies($cookies));
}

/**
 * Follow the POST's 303 back to the callback, from a browser holding these
 * binding cookies and no others.
 *
 * @param  array<string, string>  $cookies
 */
function continueFromApple(TestResponse $post, array $cookies, bool $json = false): TestResponse
{
    return resumeAt($post->assertStatus(303)->headers->get('Location'), $cookies, $json);
}

/**
 * @param  array<string, string>  $cookies
 */
function resumeAt(string $url, array $cookies = [], bool $json = false): TestResponse
{
    Cookie::flushQueuedCookies();

    return test()->call('GET', $url, [], sentCookies($cookies), [], $json ? ['HTTP_ACCEPT' => 'application/json'] : []);
}

/**
 * Sign in at Apple and come back through the POST, with the cookie the
 * browser was given: what the continuation answers.
 */
function signInAtApple(FakeIdentityProvider $apple): TestResponse
{
    [$url, $cookie] = startAtApple();

    return continueFromApple(postFromApple($apple->approve($url), $cookie), $cookie);
}

/**
 * Sign in with Apple through Keyring::sso() alone: who comes back.
 */
function appleIdentity(FakeIdentityProvider $apple): Identity
{
    $url = Keyring::sso()->start('apple', 'login', SSO_CALLBACK);
    $state = authorizationQuery($url)['state'];
    $name = app(CallbackBindings::class)->cookieName($state);
    $cookie = Cookie::queued($name)->getValue();
    parse_str((string) parse_url($apple->approve($url), PHP_URL_QUERY), $fields);

    $resume = Keyring::sso()->hold(Request::create(SSO_CALLBACK, 'POST', $fields, [$name => $cookie]), 'apple');

    return Keyring::sso()->complete(Request::create($resume, 'GET', [], [$name => $cookie]), 'apple');
}

function linkApple(User $user): Authenticator
{
    return Authenticator::factory()->sso('apple', APPLE_SUBJECT, AppleProvider::ISSUER)->for($user, 'authenticatable')->create();
}

describe('sending the user to Apple', function () {
    it('asks for the name and address with a form post, a state and a nonce, and no PKCE', function () {
        [$url] = startAtApple();
        $query = authorizationQuery($url);

        expect($url)->toStartWith('https://appleid.apple.com/auth/authorize?')
            ->and($query)->toMatchArray([
                'response_type' => 'code',
                'response_mode' => 'form_post',
                'client_id' => FakeIdentityProvider::CLIENT_ID,
                'redirect_uri' => route('keyring.sso.callback', 'apple'),
                'scope' => 'name email',
            ])
            ->and($query['state'])->toHaveLength(43)
            ->and($query['nonce'])->toHaveLength(43)
            ->and($query)->not->toHaveKeys(['code_challenge', 'code_challenge_method', 'login_hint', 'claims', 'max_age', 'prompt']);
    });

    it('gives the browser a cookie that only the callback is sent, from any site', function () {
        [$url, $cookies] = startAtApple();
        $name = array_key_first($cookies);
        $cookie = collect(test()->get(route('keyring.sso.redirect', 'apple'))->headers->getCookies())->firstWhere(fn (SymfonyCookie $cookie) => str_starts_with($cookie->getName(), 'sso_binding_'));

        expect($name)->toBe('sso_binding_'.substr(hash('sha256', authorizationQuery($url)['state']), 0, 16))
            ->and($cookies[$name])->toHaveLength(43)
            ->and($cookie->getSameSite())->toBe('none')
            ->and($cookie->isSecure())->toBeTrue()
            ->and($cookie->isHttpOnly())->toBeTrue()
            ->and($cookie->getPath())->toBe('/auth/apple/callback')
            ->and($cookie->getDomain())->toBeNull()
            ->and($cookie->getExpiresTime())->toBeLessThanOrEqual(now()->addMinutes(10)->getTimestamp());
    });

    it('names the cookie with the prefix a page over plain http cannot set, on https', function () {
        config(['app.url' => 'https://app.test']);

        expect(app(CallbackBindings::class)->cookieName('state'))->toBe('__Secure-sso_binding_'.substr(hash('sha256', 'state'), 0, 16));

        config(['keyring.sso.cookie' => 'post_binding']);

        expect(app(CallbackBindings::class)->cookieName('state'))->toBe('__Secure-post_binding_'.substr(hash('sha256', 'state'), 0, 16));
    });

    it('gives no cookie for a provider that sends the user back with a get', function () {
        new FakeIdentityProvider()->register('fake');

        $names = collect(test()->get(route('keyring.sso.redirect', 'fake'))->headers->getCookies())->map->getName();

        expect($names->filter(fn (string $name) => str_contains($name, 'keyring_sso_'))->all())->toBe([]);
    });

    it('signs a fresh client secret for each code, for Apple, with the team\'s key', function () {
        appleIdentity($this->apple);

        Http::assertSent(function (ClientRequest $request) {
            if ($request->url() !== 'https://appleid.apple.com/auth/token') {
                return false;
            }

            [$header, $claims] = array_map(fn (string $part) => json_decode(Base64UrlSafe::decodeNoPadding($part), true), array_slice(explode('.', $request['client_secret']), 0, 2));

            return $header === ['alg' => 'ES256', 'kid' => FakeIdentityProvider::KEY_ID]
                && $claims['iss'] === FakeIdentityProvider::TEAM_ID
                && $claims['sub'] === FakeIdentityProvider::CLIENT_ID
                && $claims['aud'] === 'https://appleid.apple.com'
                && $claims['exp'] - $claims['iat'] === AppleProvider::SECRET_FOR
                && $request['client_id'] === FakeIdentityProvider::CLIENT_ID
                && ! isset($request['code_verifier'])
                && ! $request->hasHeader('Authorization');
        });
    });
});

describe('the form post', function () {
    it('signs in the user who linked the account, through the post and back', function () {
        linkApple($this->user);

        signInAtApple($this->apple)->assertRedirect('/dashboard');

        $this->assertAuthenticatedAs($this->user);
        expect(logEntry('signed_in')->meta['factors'])->toBe(['sso']);
    });

    it('sends the browser on to the callback with a one-time key, and nothing it posted', function () {
        [$url, $cookie] = startAtApple();
        $callback = $this->apple->approve($url);

        $location = postFromApple($callback, $cookie)->assertStatus(303)->headers->get('Location');

        expect($location)->toStartWith(route('keyring.sso.callback', 'apple').'?resume=')
            ->and(Str::after($location, 'resume='))->toHaveLength(43)
            ->and($location)->not->toContain(authorizationQuery($callback)['code'])
            ->and($location)->not->toContain(authorizationQuery($callback)['state']);
    });

    it('takes the post without the session, so the browser keeps its own', function () {
        [$url, $cookie] = startAtApple();

        $post = postFromApple($this->apple->approve($url), $cookie);

        expect($post->getCookie(config('session.cookie')))->toBeNull()
            ->and(collect($post->headers->getCookies())->map->getName()->all())->toBe([]);
    });

    it('asks the post for no csrf token, and starts no session for it', function () {
        $middleware = app('router')->gatherRouteMiddleware(Route::getRoutes()->getByName('keyring.sso.hold'));

        expect($middleware)->not->toContain(StartSession::class)
            ->and($middleware)->not->toContain(PreventRequestForgery::class);
    });

    it('takes the cookie back once the browser comes back with the key', function () {
        linkApple($this->user);
        [$url, $cookie] = startAtApple();

        $continued = continueFromApple(postFromApple($this->apple->approve($url), $cookie), $cookie);

        expect($continued->getCookie(array_key_first($cookie), decrypt: false)->getExpiresTime())->toBeLessThan(now()->getTimestamp());
    });

    it('refuses a post without the cookie the sign in was started with', function () {
        linkApple($this->user);
        [$url, $cookie] = startAtApple();

        $post = postFromApple($this->apple->approve($url), []);

        expect($post->assertStatus(303)->headers->get('Location'))->toBe(route('keyring.sso.callback', 'apple'));
        continueFromApple($post, $cookie)
            ->assertRedirect(route('login'))
            ->assertSessionHasErrors(['email' => __('keyring::keyring.sso_failed', ['provider' => 'Apple'])]);
        $this->assertGuest();
    });

    it('refuses a post with another browser\'s cookie', function () {
        linkApple($this->user);
        [$url, $cookie] = startAtApple();
        [, $theirs] = startAtApple();

        $post = postFromApple($this->apple->approve($url), $theirs);

        expect($post->headers->get('Location'))->toBe(route('keyring.sso.callback', 'apple'));
        continueFromApple($post, $cookie)->assertSessionHasErrors('email');
        $this->assertGuest();
    });

    it('refuses a key brought back with another browser\'s cookie', function () {
        linkApple($this->user);
        [$url, $cookie] = startAtApple();
        [, $theirs] = startAtApple();

        continueFromApple(postFromApple($this->apple->approve($url), $cookie), $theirs)->assertSessionHasErrors('email');

        $this->assertGuest();
    });

    it('takes a key once', function () {
        linkApple($this->user);
        [$url, $cookie] = startAtApple();
        $post = postFromApple($this->apple->approve($url), $cookie);

        continueFromApple($post, $cookie)->assertRedirect('/dashboard');
        Auth::logout();

        continueFromApple($post, $cookie)->assertSessionHasErrors('email');
        $this->assertGuest();
    });

    it('holds a state\'s post once', function () {
        linkApple($this->user);
        [$url, $cookie] = startAtApple();
        $callback = $this->apple->approve($url);
        postFromApple($callback, $cookie)->assertStatus(303);

        expect(postFromApple($callback, $cookie)->headers->get('Location'))->toBe(route('keyring.sso.callback', 'apple'));
    });

    it('refuses a key that has expired', function () {
        linkApple($this->user);
        [$url, $cookie] = startAtApple();
        $post = postFromApple($this->apple->approve($url), $cookie);

        $this->travel(CallbackBindings::HOLD_FOR + 1)->seconds();

        continueFromApple($post, $cookie)->assertSessionHasErrors('email');
        $this->assertGuest();
    });

    it('refuses a key it never gave, and one too long to be one', function (string $key) {
        linkApple($this->user);
        [, $cookie] = startAtApple();

        resumeAt(route('keyring.sso.callback', ['apple', 'resume' => $key]), $cookie)->assertSessionHasErrors('email');

        $this->assertGuest();
    })->with([
        'unknown' => [str_repeat('a', 43)],
        'too long' => [str_repeat('a', 65)],
    ]);

    it('refuses a code and state sent straight to the callback, as Apple never does', function () {
        linkApple($this->user);
        [$url, $cookie] = startAtApple();

        resumeAt($this->apple->approve($url), $cookie)->assertSessionHasErrors('email');

        $this->assertGuest();
    });

    it('can\'t finish an attacker\'s own sign in in another browser, with their cookie planted', function () {
        linkApple($this->user);
        // The attacker's sign in: their state and cookie, in their session.
        [$url, $theirs] = startAtApple();
        $callback = $this->apple->approve($url);
        session()->flush();

        // The victim's browser posts it, holding the attacker's cookie, and
        // comes back with its own session, which has no such state.
        continueFromApple(postFromApple($callback, $theirs), $theirs)->assertSessionHasErrors('email');

        $this->assertGuest();
    });

    it('can\'t finish a sign in with a code from another, even with the state and cookie', function () {
        linkApple($this->user);
        [$url, $cookie] = startAtApple();
        [$other] = startAtApple();
        $code = authorizationQuery($this->apple->approve($other))['code'];
        $callback = $this->apple->approve($url);

        continueFromApple(postFromApple(str_replace(authorizationQuery($callback)['code'], $code, $callback), $cookie), $cookie)
            ->assertSessionHasErrors('email');

        $this->assertGuest();
    });

    it('goes back to the login page quietly when the user cancelled at Apple', function () {
        [$url, $cookie] = startAtApple();

        continueFromApple(postFromApple($this->apple->deny($url), $cookie), $cookie)
            ->assertRedirect(route('login'))
            ->assertSessionHas('status', 'sso-cancelled')
            ->assertSessionHasNoErrors();
    });

    it('keeps the cookie to this host when the session cookie is shared with subdomains', function () {
        config(['session.domain' => '.example.com']);
        Cookie::flushQueuedCookies();

        $cookie = collect($this->get(route('keyring.sso.redirect', 'apple'))->headers->getCookies())
            ->first(fn (SymfonyCookie $cookie) => str_starts_with($cookie->getName(), 'sso_binding_'));

        expect($cookie->getDomain())->toBeNull();
    });

    it('lets a browser have several sign ins at Apple going at once', function () {
        linkApple($this->user);
        [$first, $firstCookie] = startAtApple();
        [, $secondCookie] = startAtApple();

        // The second didn't take the first one's cookie's place.
        expect(array_keys($firstCookie))->not->toBe(array_keys($secondCookie));
        continueFromApple(postFromApple($this->apple->approve($first), $firstCookie), $firstCookie)->assertRedirect('/dashboard');

        $this->assertAuthenticatedAs($this->user);
    });

    it('leaves the cookie alone on a callback without a key, and writes nothing for a key that holds nothing', function () {
        [, $cookie] = startAtApple();
        $key = str_repeat('b', 43);

        $plain = resumeAt(route('keyring.sso.callback', 'apple'), $cookie);
        resumeAt(route('keyring.sso.callback', ['apple', 'resume' => $key]), $cookie);

        expect(collect($plain->headers->getCookies())->map->getName()->all())->not->toContain(array_key_first($cookie))
            ->and(Cache::store(config('cache.limiter'))->has('keyring:sso:held:'.hash('sha256', $key).':claimed'))->toBeFalse();
    });

    it('answers 404 for a provider that sends the user back with a get', function () {
        new FakeIdentityProvider()->register('fake');

        $this->post(route('keyring.sso.callback', 'fake'))->assertNotFound();

        expect(fn () => Keyring::sso()->hold(Request::create(SSO_CALLBACK, 'POST'), 'fake'))->toThrow(InvalidArgumentException::class);
    });

    it('counts posts against the per-ip limit, and refuses past it without a session', function () {
        foreach (range(1, 60) as $ignored) {
            $this->post(route('keyring.sso.callback', 'apple'), ['state' => 'x'])->assertStatus(303);
        }

        $refused = $this->post(route('keyring.sso.callback', 'apple'), ['state' => 'x'])->assertStatus(429);

        expect($refused->headers->getCookies())->toBe([]);
    });

    it('answers 404 for a provider that is not configured', function () {
        $this->post(route('keyring.sso.callback', 'nobody'))->assertNotFound();
    });

    it('links an account at Apple, through the post and back', function () {
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
        Cookie::flushQueuedCookies();
        $started = $this->postJson(route('keyring.authenticators.store', 'sso'), ['provider' => 'apple', 'password' => 'password'])->assertOk();
        $url = $started->json('enrollment.url');
        $cookie = bindingCookies($started);

        continueFromApple(postFromApple($this->apple->approve($url), $cookie), $cookie)->assertSessionHas('status', 'authenticator-added');

        expect($this->user->authenticators()->where('factor', 'sso')->sole()->meta('issuer'))->toBe(AppleProvider::ISSUER);
    });
});

describe('coming back to the callback after a detour', function () {
    beforeEach(function () {
        Route::get('/settings/danger', fn () => 'danger zone')->middleware(['web', 'auth', 'keyring.fresh:15m']);
        Route::middleware(['web', 'auth'])->get('/settings/password', fn () => 'choose a new password');
    });

    /**
     * Begin linking Apple as the signed-in user: the authorization URL, and
     * the binding cookie the answer gave.
     *
     * @return array{string, array<string, string>}
     */
    function beginAppleLink(): array
    {
        Cookie::flushQueuedCookies();
        $started = test()->postJson(route('keyring.authenticators.store', 'sso'), ['provider' => 'apple', 'password' => 'password'])->assertOk();

        return [$started->json('enrollment.url'), bindingCookies($started)];
    }

    it('finishes a link once the user has confirmed it\'s them, at the same url', function () {
        config(['keyring.changes_middleware' => ['keyring.fresh:5m']]);
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
        [$url, $cookie] = beginAppleLink();
        $this->travel(6)->minutes();
        $post = postFromApple($this->apple->approve($url), $cookie);
        $resume = $post->headers->get('Location');

        continueFromApple($post, $cookie)->assertRedirect(route('keyring.confirm.challenge'));
        expect($this->user->keyring->refresh()->of('sso'))->toBeEmpty();

        $this->post(route('keyring.confirm.verify', 'password'), ['password' => 'password'])->assertRedirect($resume);
        resumeAt($resume)->assertSessionHas('status', 'authenticator-added');

        expect($this->user->keyring->refresh()->of('sso'))->toHaveCount(1);
    });

    it('answers a frontend with a 423, and finishes the link when it comes back with the key', function () {
        config(['keyring.changes_middleware' => ['keyring.fresh:5m']]);
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1);
        [$url, $cookie] = beginAppleLink();
        $this->travel(6)->minutes();
        $post = postFromApple($this->apple->approve($url), $cookie);

        continueFromApple($post, $cookie, json: true)->assertStatus(423);

        $this->postJson(route('keyring.confirm.verify', 'password'), ['password' => 'password'])->assertOk();
        resumeAt($post->headers->get('Location'), json: true)->assertOk()->assertJsonPath('status', 'authenticator-added');

        // Done with, it's gone from the session too.
        resumeAt($post->headers->get('Location'), json: true)->assertUnprocessable();
        expect($this->user->keyring->refresh()->of('sso'))->toHaveCount(1);
    });

    it('confirms a step-up at Apple', function () {
        config(['keyring.sso.providers.apple.freshness' => 'round_trip']);
        linkApple($this->user);
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());

        $this->get('/settings/danger')->assertRedirect(route('keyring.confirm.challenge'));
        $link = $this->getJson(route('keyring.confirm.challenge', 'sso'))->assertOk()->json('props.challenge.url');
        Cookie::flushQueuedCookies();
        $started = $this->get($link)->assertRedirect();

        continueFromApple(postFromApple($this->apple->approve($started->headers->get('Location')), bindingCookies($started)), bindingCookies($started))
            ->assertRedirect('http://localhost/settings/danger');
        $this->get('/settings/danger')->assertOk();
    });

    it('lets a user held for a new password confirm at Apple', function () {
        config(['keyring.sso.providers.apple.freshness' => 'round_trip', 'keyring.password_change_url' => '/settings/password']);
        Route::middleware(['web', 'auth', 'keyring.fresh:15m'])->get('/settings/password', fn () => 'choose a new password');
        $link = linkApple($this->user);
        $this->actingAs($this->user)->withAssurance(Assurance::AAL1)->freshAt(now()->subHour());
        Keyring::requirePasswordChange($this->user);

        $this->get('/settings/password')->assertRedirect(route('keyring.confirm.challenge'));
        Cookie::flushQueuedCookies();
        $started = $this->get(route('keyring.sso.confirm', ['authenticator' => $link->id]))->assertRedirect();

        continueFromApple(postFromApple($this->apple->approve($started->headers->get('Location')), bindingCookies($started)), bindingCookies($started))
            ->assertRedirect('http://localhost/settings/password');
        $this->get('/settings/password')->assertOk();
    });

    it('signs in after a 429, at the same url', function () {
        linkApple($this->user);
        [$url, $cookie] = startAtApple();
        $post = postFromApple($this->apple->approve($url), $cookie);

        // Someone else at the address used up the limit meanwhile.
        foreach (range(1, 60) as $ignored) {
            RateLimiter::hit(md5('keyring-login-options127.0.0.1'));
        }
        continueFromApple($post, $cookie)->assertStatus(429);

        RateLimiter::clear(md5('keyring-login-options127.0.0.1'));
        resumeAt($post->headers->get('Location'))->assertRedirect('/dashboard');
        $this->assertAuthenticatedAs($this->user);
    });
});

describe('who Apple says signed in', function () {
    it('takes the subject, the address and, only the first time, the name', function () {
        $first = appleIdentity($this->apple);
        $second = appleIdentity($this->apple);

        expect($first->issuer)->toBe('https://appleid.apple.com')
            ->and($first->subject)->toBe(APPLE_SUBJECT)
            ->and($first->email)->toBe('taylor@example.com')
            ->and($first->emailVerified)->toBeTrue()
            ->and($first->name)->toBe('Taylor Otwell')
            ->and($first->claims['user'])->toBe(['name' => ['firstName' => 'Taylor', 'lastName' => 'Otwell'], 'email' => 'taylor@example.com'])
            ->and($first->claims['email_verified'])->toBeTrue()
            ->and($first->claims['is_private_email'])->toBeFalse()
            ->and($first->authTime)->toBeNull()
            ->and($second->subject)->toBe(APPLE_SUBJECT)
            ->and($second->name)->toBeNull()
            ->and($second->claims)->not->toHaveKey('user');
    });

    it('hands the name to the sign in it came with', function () {
        Event::fake([ProviderIdentityAccepted::class]);
        linkApple($this->user);

        signInAtApple($this->apple->named('Tay', 'O'));

        Event::assertDispatched(ProviderIdentityAccepted::class, fn (ProviderIdentityAccepted $event) => $event->identity->name === 'Tay O');
    });

    it('takes an empty user as none', function () {
        $this->apple->postsUser('{}');

        $identity = appleIdentity($this->apple);

        expect($identity->name)->toBeNull()->and($identity->claims)->not->toHaveKey('user');
    });

    it('takes a name with only one part, and none that is blank', function (array $name, ?string $expected) {
        $this->apple->named(...$name);

        expect(appleIdentity($this->apple)->name)->toBe($expected);
    })->with([
        'first only' => [['Taylor', ' '], 'Taylor'],
        'blank' => [['', ''], null],
    ]);

    it('takes a private relay address as verified and private', function (array $claims) {
        $identity = appleIdentity($this->apple->signIn(['email' => 'x7kq2m9p4d@privaterelay.appleid.com', ...$claims]));

        expect($identity->email)->toBe('x7kq2m9p4d@privaterelay.appleid.com')
            ->and($identity->emailVerified)->toBeTrue()
            ->and($identity->claims['is_private_email'])->toBeTrue();
    })->with([
        'said as a string' => [['is_private_email' => 'true']],
        'said as a boolean' => [['is_private_email' => true]],
        'not said' => [['is_private_email' => null]],
    ]);

    it('reads email_verified as a boolean or a string of one', function (mixed $verified, bool $expected) {
        expect(appleIdentity($this->apple->signIn(['email_verified' => $verified]))->emailVerified)->toBe($expected);
    })->with([
        'true' => [true, true],
        '"true"' => ['true', true],
        'false' => [false, false],
        '"false"' => ['false', false],
        'left out' => [null, false],
    ]);

    it('refuses ID tokens that fail a check', function (array $claims, string $why) {
        $this->apple->withClaims($claims);

        [$reason, $message] = ssoFailure(fn () => appleIdentity($this->apple));

        expect($reason)->toBe(SsoFailure::InvalidToken)->and($message)->toContain($why);
    })->with([
        'another nonce' => [['nonce' => str_repeat('a', 43)], 'another sign in'],
        'no nonce' => [['nonce' => null], 'another sign in'],
        'another audience' => [['aud' => 'com.example.other'], 'another app'],
        'another issuer' => [['iss' => 'https://idp.test'], 'another issuer'],
        'expired' => [['exp' => 1_000_000_000], 'expired'],
    ]);

    it('refuses an ID token Apple\'s keys did not sign', function () {
        [$reason] = ssoFailure(fn () => appleIdentity($this->apple->signedWithUnpublishedKey()));

        expect($reason)->toBe(SsoFailure::InvalidToken);
    });

    it('refuses a code Apple won\'t exchange for a secret signed with another key', function () {
        config(['keyring.sso.providers.apple.private_key' => FakeIdentityProvider::apple()->privateKey()]);

        expect(ssoFailure(fn () => appleIdentity($this->apple))[0])->toBe(SsoFailure::ExchangeFailed);
    });
});

describe('configuring Apple', function () {
    it('is never fresh, and can\'t be made to reauthenticate', function () {
        expect(Keyring::sso()->freshness('apple'))->toBe(SsoFreshness::Never)
            ->and(Keyring::sso()->provider('apple')->supportsReauthentication())->toBeFalse()
            ->and(Keyring::sso()->provider('apple')->label())->toBe('Apple');

        config(['keyring.sso.providers.apple.freshness' => 'reauthenticate']);

        expect(fn () => Keyring::sso()->provider('apple'))->toThrow(InvalidArgumentException::class, "can't be asked for a new sign in");
    });

    it('needs the team, the key and its ID', function (string $key) {
        config(["keyring.sso.providers.apple.{$key}" => null]);

        expect(fn () => Keyring::sso()->provider('apple'))->toThrow(InvalidArgumentException::class, "needs a {$key}");
    })->with(['team_id', 'key_id', 'private_key']);

    it('refuses a key that isn\'t a Sign in with Apple key', function (Closure $key) {
        config(['keyring.sso.providers.apple.private_key' => $key()]);

        expect(fn () => Keyring::sso()->provider('apple'))->toThrow(InvalidArgumentException::class, 'isn\'t a Sign in with Apple key');
    })->with([
        'not a key' => [fn () => "-----BEGIN PRIVATE KEY-----\nnope\n-----END PRIVATE KEY-----"],
        'a file that is not there' => [fn () => '/nowhere/AuthKey_ABC123.p8'],
        'an RSA key' => [function () {
            openssl_pkey_export(openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]), $pem);

            return $pem;
        }],
    ]);

    it('takes the key from the .p8 file, or with its line breaks escaped', function (Closure $key) {
        config(['keyring.sso.providers.apple.private_key' => $key($this->apple->privateKey())]);

        expect(appleIdentity($this->apple)->subject)->toBe(APPLE_SUBJECT);
    })->with([
        'a path' => [function (string $pem) {
            file_put_contents($path = tempnam(sys_get_temp_dir(), 'AuthKey_'), $pem);

            return $path;
        }],
        'escaped line breaks' => [fn (string $pem) => str_replace("\n", '\n', $pem)],
    ]);

    it('takes scopes of its own, without openid', function () {
        config(['keyring.sso.providers.apple.scopes' => ['email']]);

        expect(authorizationQuery(Keyring::sso()->start('apple', 'login', SSO_CALLBACK))['scope'])->toBe('email');
    });
});
