<?php

declare(strict_types=1);

use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Keyring\Events\ProviderNotified;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\SingleSignOn;
use Keyring\Models\Authenticator;
use Keyring\Sso\ProviderNotification;
use Keyring\Sso\Providers\AppleProvider;
use Keyring\Testing\FakeIdentityProvider;

beforeEach(function () {
    Http::preventStrayRequests();
    Keyring::factors([Password::class, SingleSignOn::class]);

    $this->apple = FakeIdentityProvider::apple()->register('apple');
    reloadRoutes();
    $this->user = taylor();
    $this->link = Authenticator::factory()->sso('apple', '001234.8f2b1c9e0d7a4b6c.0921', AppleProvider::ISSUER)
        ->for($this->user, 'authenticatable')
        ->create(['secret' => 'fake-refresh-kept']);
});

function notifyFromApple(array $body): TestResponse
{
    return test()->postJson(route('keyring.sso.notifications', 'apple'), $body);
}

it('unlinks a user who stopped using Apple with the app, or deleted their Apple Account, without revoking', function (string $type) {
    Event::fake([ProviderNotified::class]);

    notifyFromApple($this->apple->notification($type))->assertOk();

    expect(Authenticator::find($this->link->id))->toBeNull()
        ->and($this->apple->revoked)->toBe([])
        ->and(logEntry('provider_unlinked')->meta)->toEqual(['name' => $this->link->name, 'provider' => 'apple', 'reason' => $type])
        ->and(logEntry('provider_unlinked')->authenticatable_id)->toBe($this->user->id);
    Event::assertDispatched(ProviderNotified::class, fn (ProviderNotified $event) => $event->user->is($this->user)
        && $event->authenticator->id === $this->link->id
        && $event->notification->type === $type
        && $event->notification->unlinks());
})->with([ProviderNotification::CONSENT_REVOKED, ProviderNotification::ACCOUNT_DELETED]);

it('keeps whether a relay address forwards mail on the link, and says so', function () {
    Event::fake([ProviderNotified::class]);

    notifyFromApple($this->apple->notification(ProviderNotification::EMAIL_DISABLED, ['email' => 'x7kq2m9p4d@privaterelay.appleid.com', 'is_private_email' => 'true']))->assertOk();

    expect($this->link->fresh()->meta('email_forwarding'))->toBeFalse();
    Event::assertDispatched(ProviderNotified::class, fn (ProviderNotified $event) => $event->notification->email === 'x7kq2m9p4d@privaterelay.appleid.com' && ! $event->notification->unlinks());

    notifyFromApple($this->apple->notification(ProviderNotification::EMAIL_ENABLED))->assertOk();

    expect($this->link->fresh()->meta('email_forwarding'))->toBeTrue()
        ->and(loggedTypes())->toBe([]);
});

it('acts on a notification once, however often Apple sends it', function () {
    Event::fake([ProviderNotified::class]);
    $body = $this->apple->notification(ProviderNotification::EMAIL_DISABLED);

    notifyFromApple($body)->assertOk();
    $this->link->withMeta('email_forwarding', true)->save();
    notifyFromApple($body)->assertOk();

    expect($this->link->fresh()->meta('email_forwarding'))->toBeTrue();
    Event::assertDispatchedTimes(ProviderNotified::class, 1);
});

it('answers one for an account nobody linked, or of a type it doesn\'t know, and does nothing', function (Closure $body) {
    Event::fake([ProviderNotified::class]);

    notifyFromApple($body($this->apple))->assertOk();

    expect(Authenticator::find($this->link->id))->not->toBeNull();
    Event::assertNotDispatched(ProviderNotified::class);
})->with([
    'nobody linked' => [fn (FakeIdentityProvider $apple) => $apple->notification(ProviderNotification::CONSENT_REVOKED, ['sub' => 'someone-else'])],
    'another type' => [fn (FakeIdentityProvider $apple) => $apple->notification('something-new')],
]);

it('refuses one that isn\'t Apple\'s, for this app and recent', function (Closure $body) {
    Event::fake([ProviderNotified::class]);

    notifyFromApple($body($this->apple))->assertStatus(400);

    expect(Authenticator::find($this->link->id))->not->toBeNull();
    Event::assertNotDispatched(ProviderNotified::class);
})->with([
    'no payload' => [fn () => []],
    'not a JWT' => [fn () => ['payload' => 'nope']],
    'unsigned' => [fn (FakeIdentityProvider $apple) => $apple->unsigned()->notification(ProviderNotification::CONSENT_REVOKED)],
    'signed with another key' => [fn (FakeIdentityProvider $apple) => $apple->signedWithUnpublishedKey()->notification(ProviderNotification::CONSENT_REVOKED)],
    'another issuer' => [fn (FakeIdentityProvider $apple) => $apple->notification(ProviderNotification::CONSENT_REVOKED, claims: ['iss' => 'https://idp.test'])],
    'another app' => [fn (FakeIdentityProvider $apple) => $apple->notification(ProviderNotification::CONSENT_REVOKED, claims: ['aud' => 'com.example.other'])],
    'too old' => [fn (FakeIdentityProvider $apple) => $apple->notification(ProviderNotification::CONSENT_REVOKED, claims: ['iat' => now()->subDays(2)->getTimestamp()])],
    'from the future' => [fn (FakeIdentityProvider $apple) => $apple->notification(ProviderNotification::CONSENT_REVOKED, claims: ['iat' => now()->addHour()->getTimestamp()])],
    'no event' => [fn (FakeIdentityProvider $apple) => $apple->notification(ProviderNotification::CONSENT_REVOKED, claims: ['events' => null])],
    'no user' => [fn (FakeIdentityProvider $apple) => $apple->notification(ProviderNotification::CONSENT_REVOKED, ['sub' => ''])],
]);

it('takes notifications without the session or a csrf token, and limits them per address', function () {
    $middleware = app('router')->gatherRouteMiddleware(Route::getRoutes()->getByName('keyring.sso.notifications'));

    expect($middleware)->not->toContain(StartSession::class)
        ->and($middleware)->not->toContain(PreventRequestForgery::class)
        ->and($middleware)->toContain('Illuminate\Routing\Middleware\ThrottleRequests:keyring-provider-notifications');

    $answer = $this->post(route('keyring.sso.notifications', 'apple'), $this->apple->notification(ProviderNotification::EMAIL_ENABLED))->assertOk();

    expect($answer->headers->getCookies())->toBe([]);
});

it('answers 404 for a provider that sends no notifications', function () {
    new FakeIdentityProvider()->register('fake');
    reloadRoutes();

    $this->postJson(route('keyring.sso.notifications', 'fake'), ['payload' => 'x'])->assertNotFound();
    $this->postJson(route('keyring.sso.notifications', 'nobody'), ['payload' => 'x'])->assertNotFound();
});

it('queues the event without the link\'s secret', function () {
    $event = new ProviderNotified($this->user, $this->link, new ProviderNotification('apple', AppleProvider::ISSUER, '001234.8f2b1c9e0d7a4b6c.0921', ProviderNotification::EMAIL_DISABLED, 'jti'));

    $queued = unserialize(serialize($event));

    expect($queued->authenticator->id)->toBe($this->link->id)
        ->and($queued->authenticator->getAttributes())->not->toHaveKey('secret')
        ->and(serialize($event))->not->toContain('fake-refresh-kept');
});
