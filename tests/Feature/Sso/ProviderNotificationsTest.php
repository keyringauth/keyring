<?php

declare(strict_types=1);

use Illuminate\Database\Events\TransactionBeginning;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Keyring\Contracts\SessionRegistry;
use Keyring\Enums\Assurance;
use Keyring\Enums\SessionEndReason;
use Keyring\Events\ProviderNotified;
use Keyring\Events\RegisteredSessionEnded;
use Keyring\Events\SessionsRevoked;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\SingleSignOn;
use Keyring\Models\Authenticator;
use Keyring\Sessions\RegisteredSession;
use Keyring\Sso\Metadata;
use Keyring\Sso\ProviderNotification;
use Keyring\Sso\Providers\AppleProvider;
use Keyring\Sso\Providers\OidcProvider;
use Keyring\Testing\FakeIdentityProvider;
use Keyring\Tests\Fixtures\User;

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

/**
 * A session of the user's in the registry, signed in an hour ago unless
 * it says when.
 */
function sessionOf(User $user, string $id = 'apple-session', ?int $signedInAt = null): string
{
    app(SessionRegistry::class)->save(new RegisteredSession($id, (string) $user->id, RegisteredSession::typeOf($user), 'web', null, Assurance::AAL1, null, null, $signedInAt ?? now()->subHour()->getTimestamp(), now()->getTimestamp(), now()->addHour()->getTimestamp()));

    return $id;
}

it('signs a user who stopped using Apple with the app out, and forgets the link\'s refresh token without revoking it', function () {
    Event::fake([ProviderNotified::class, RegisteredSessionEnded::class]);
    $session = sessionOf($this->user);

    notifyFromApple($this->apple->notification(ProviderNotification::CONSENT_REVOKED))->assertOk()->assertExactJson([]);

    expect($this->link->fresh())->not->toBeNull()
        ->and($this->link->fresh()->secret)->toBeNull()
        ->and($this->apple->revoked)->toBe([])
        ->and(app(SessionRegistry::class)->find($session)->revokedAt)->not->toBeNull()
        ->and(loggedTypes())->toBe(['sessions_revoked']);
    Event::assertDispatched(RegisteredSessionEnded::class, fn (RegisteredSessionEnded $event) => $event->reason === SessionEndReason::ProviderSignedOut);
    Event::assertDispatched(ProviderNotified::class, fn (ProviderNotified $event) => $event->user->is($this->user)
        && $event->authenticator->id === $this->link->id
        && $event->notification->signsOut()
        && ! $event->notification->unlinks());
});

it('lets a user who stopped using Apple with the app sign in with it again', function () {
    notifyFromApple($this->apple->notification(ProviderNotification::CONSENT_REVOKED))->assertOk();

    signInAtApple($this->apple)->assertRedirect('/dashboard');

    $this->assertAuthenticatedAs($this->user);
});

it('unlinks and signs out a user who deleted their Apple Account, without revoking, even when it was their only way in', function (string $type) {
    Event::fake([ProviderNotified::class]);
    $user = User::create(['name' => 'Apple Only', 'email' => 'only@example.com', 'password' => null]);
    $link = Authenticator::factory()->sso('apple', 'only-apple', AppleProvider::ISSUER)->for($user, 'authenticatable')->create(['secret' => 'fake-refresh-only']);
    $session = sessionOf($user);

    notifyFromApple($this->apple->notification($type, ['sub' => 'only-apple']))->assertOk();

    expect(Authenticator::find($link->id))->toBeNull()
        ->and($this->apple->revoked)->toBe([])
        ->and(app(SessionRegistry::class)->find($session)->revokedAt)->not->toBeNull()
        ->and(logEntry('provider_unlinked')->meta)->toEqual(['name' => $link->name, 'provider' => 'apple', 'reason' => ProviderNotification::ACCOUNT_DELETED])
        ->and(logEntry('provider_unlinked')->authenticatable_id)->toBe($user->id);
    Event::assertDispatched(ProviderNotified::class, fn (ProviderNotified $event) => $event->user->is($user)
        && $event->authenticator->id === $link->id
        && $event->notification->type === ProviderNotification::ACCOUNT_DELETED
        && $event->notification->unlinks());
})->with([
    'as Apple has sent it' => ProviderNotification::ACCOUNT_DELETED,
    'as Apple documents it' => 'account-deleted',
]);

it('leaves a link made after the event alone, however late Apple sends it, and ends only the sessions from before it', function (string $type) {
    Event::fake([ProviderNotified::class]);
    $sent = now()->subMinutes(10);
    $before = sessionOf($this->user, 'before-the-event');
    $since = sessionOf($this->user, 'since-the-event', now()->subMinutes(5)->getTimestamp());

    notifyFromApple($this->apple->notification($type, ['event_time' => 0]))->assertOk();
    notifyFromApple($this->apple->notification($type, ['event_time' => $sent->getTimestampMs()]))->assertOk();
    notifyFromApple($this->apple->notification($type, ['event_time' => $sent->getTimestamp()]))->assertOk();
    notifyFromApple($this->apple->notification($type, ['event_time' => null], ['iat' => $sent->getTimestamp()]))->assertOk();

    expect($this->link->fresh())->not->toBeNull()
        ->and($this->link->fresh()->secret)->toBe('fake-refresh-kept')
        ->and(app(SessionRegistry::class)->find($before)->revokedAt)->not->toBeNull()
        ->and(app(SessionRegistry::class)->find($since)->revokedAt)->toBeNull();
    Event::assertNotDispatched(ProviderNotified::class);
})->with([ProviderNotification::CONSENT_REVOKED, ProviderNotification::ACCOUNT_DELETED]);

it('leaves a session that has already expired for the expiry sweep on a late sign-out', function () {
    Event::fake([ProviderNotified::class, SessionsRevoked::class, RegisteredSessionEnded::class]);
    $expired = sessionOf($this->user);
    $registry = app(SessionRegistry::class);
    $registry->update($expired, ['expiresAt' => now()->getTimestamp()]);

    notifyFromApple($this->apple->notification(ProviderNotification::CONSENT_REVOKED, ['event_time' => now()->subMinutes(10)->getTimestampMs()]))->assertOk();

    expect($registry->find($expired)->revokedAt)->toBeNull();
    Event::assertNotDispatched(RegisteredSessionEnded::class);
    Event::assertNotDispatched(SessionsRevoked::class);
    Event::assertNotDispatched(ProviderNotified::class);
});

it('ends the sessions from before a late revocation, and keeps the one the user signed in with Apple to since and its token', function () {
    Event::fake([ProviderNotified::class, SessionsRevoked::class, RegisteredSessionEnded::class]);
    $this->link->forceFill(['created_at' => now()->subDay()])->save();
    $revoked = now()->subMinutes(10);
    $before = sessionOf($this->user, 'before-the-event');

    // They stopped using Apple ten minutes ago, then signed in with it
    // again, before Apple's notification of the first came.
    signInAtApple($this->apple)->assertRedirect('/dashboard');
    $since = app(SessionRegistry::class)->forUser($this->user)->firstWhere('id', '!=', $before)->id;
    $token = $this->link->fresh()->secret;

    notifyFromApple($this->apple->notification(ProviderNotification::CONSENT_REVOKED, ['event_time' => $revoked->getTimestampMs()]))->assertOk();

    expect(app(SessionRegistry::class)->find($before)->revokedAt)->not->toBeNull()
        ->and(app(SessionRegistry::class)->find($since)->revokedAt)->toBeNull()
        ->and($this->link->fresh()->secret)->toBe($token);
    Event::assertDispatched(SessionsRevoked::class, fn (SessionsRevoked $event) => $event->count === 1);
    Event::assertDispatched(RegisteredSessionEnded::class, fn (RegisteredSessionEnded $event) => $event->reason === SessionEndReason::ProviderSignedOut);
    Event::assertNotDispatched(ProviderNotified::class);
});

it('keeps a user who signed in with Apple again since signed in, however late Apple sends the revocation', function () {
    Event::fake([ProviderNotified::class]);
    $this->link->forceFill(['created_at' => now()->subDay()])->save();
    $revoked = now()->subMinutes(10);

    // They stopped using Apple ten minutes ago, then signed in with it
    // again, before Apple's notification of the first came.
    signInAtApple($this->apple)->assertRedirect('/dashboard');
    $session = sessionOf($this->user, signedInAt: now()->getTimestamp());
    $token = $this->link->fresh()->secret;

    notifyFromApple($this->apple->notification(ProviderNotification::CONSENT_REVOKED, ['event_time' => $revoked->getTimestampMs()]))->assertOk();

    expect($token)->toBe($this->apple->refreshTokens[0])
        ->and($this->link->fresh()->secret)->toBe($token)
        ->and(app(SessionRegistry::class)->find($session)->revokedAt)->toBeNull();
    Event::assertNotDispatched(ProviderNotified::class);
});

it('reads the Apple grant in the transaction that acts on it', function (string $type) {
    $this->link->forceFill(['created_at' => now()->subDay()])->save();
    $session = sessionOf($this->user, 'new-sign-in', now()->getTimestamp());
    $sent = now()->subMinutes(10)->getTimestampMs();
    Event::fake([ProviderNotified::class]);

    // A sign-in finished between delivery and the start of the transaction.
    Event::listen(TransactionBeginning::class, function () {
        if ($this->link->last_used_at === null) {
            $this->link->forceFill(['last_used_at' => now(), 'secret' => 'new-refresh'])->save();
        }
    });

    notifyFromApple($this->apple->notification($type, ['event_time' => $sent]))->assertOk();

    expect($this->link->fresh()?->secret)->toBe('new-refresh')
        ->and(app(SessionRegistry::class)->find($session)->revokedAt)->toBeNull();
    Event::assertNotDispatched(ProviderNotified::class);
})->with([ProviderNotification::CONSENT_REVOKED, ProviderNotification::ACCOUNT_DELETED]);

it('allows a minute of clock drift either side of the latest sign in with the link', function (int $before, bool $acts) {
    $this->link->forceFill(['created_at' => now()->subDay(), 'last_used_at' => now()->subMinutes(5)])->save();
    $session = sessionOf($this->user, signedInAt: now()->subMinutes(5)->getTimestamp());
    $happened = now()->subMinutes(5)->getTimestamp() - $before;

    notifyFromApple($this->apple->notification(ProviderNotification::CONSENT_REVOKED, ['event_time' => $happened]))->assertOk();

    expect(app(SessionRegistry::class)->find($session)->revokedAt !== null)->toBe($acts)
        ->and($this->link->fresh()->secret === null)->toBe($acts);
})->with([
    'more than a minute before it is about an earlier grant' => [OidcProvider::LEEWAY + 1, false],
    'a minute before it may be a clock running ahead' => [OidcProvider::LEEWAY, true],
    'seconds before it' => [5, true],
    'seconds after it, by a clock running behind' => [-5, true],
]);

it('acts on a notification whose work failed when Apple sends it again', function () {
    $calls = 0;
    Event::listen(ProviderNotified::class, function () use (&$calls) {
        if (++$calls === 1) {
            throw new RuntimeException('The listener failed.');
        }
    });
    $body = $this->apple->notification(ProviderNotification::ACCOUNT_DELETED);

    notifyFromApple($body)->assertServerError();

    expect($this->link->fresh())->not->toBeNull();

    notifyFromApple($body)->assertOk();

    expect(Authenticator::find($this->link->id))->toBeNull()
        ->and($calls)->toBe(2);
});

it('answers 503 to a copy that comes while the first is still being acted on, so a failure loses nothing', function (bool $fails) {
    $body = $this->apple->notification(ProviderNotification::ACCOUNT_DELETED);
    $copies = [];
    Event::listen(ProviderNotified::class, function () use ($body, $fails, &$copies) {
        if ($copies === []) {
            $copies[] = notifyFromApple($body)->status();

            if ($fails) {
                throw new RuntimeException('The listener failed.');
            }
        }
    });

    $first = notifyFromApple($body);

    expect($copies)->toBe([503])
        ->and($first->status())->toBe($fails ? 500 : 200)
        ->and(Authenticator::find($this->link->id) === null)->toBe(! $fails);

    // Apple sends it again: acted on now if the first failed, else a copy.
    notifyFromApple($body)->assertOk();

    expect(Authenticator::find($this->link->id))->toBeNull()
        ->and(loggedTypes())->toContain('provider_unlinked');
})->with([
    'the first succeeds' => false,
    'the first fails' => true,
]);

it('takes a notification for one of the notification_audiences, such as the primary App ID', function () {
    config(['keyring.sso.providers.apple.notification_audiences' => ['com.example.app']]);
    Event::fake([ProviderNotified::class]);

    notifyFromApple($this->apple->notification(ProviderNotification::EMAIL_DISABLED, claims: ['aud' => 'com.example.app']))->assertOk();
    notifyFromApple($this->apple->notification(ProviderNotification::EMAIL_DISABLED, claims: ['aud' => 'com.example.other']))->assertStatus(400);

    Event::assertDispatchedTimes(ProviderNotified::class, 1);
});

it('leaves out a notification audience that isn\'t set', function () {
    config(['keyring.sso.providers.apple.notification_audiences' => [null, '', 'com.example.app']]);

    notifyFromApple($this->apple->notification(ProviderNotification::EMAIL_DISABLED, claims: ['aud' => 'com.example.app']))->assertOk();
});

it('refuses notification_audiences that aren\'t a list of App IDs', function (mixed $audiences) {
    config(['keyring.sso.providers.apple.notification_audiences' => $audiences]);

    expect(fn () => Keyring::sso()->provider('apple'))->toThrow(InvalidArgumentException::class, 'notification_audiences');
})->with([
    'a string' => 'com.example.app',
    'a number' => [[42]],
    'not a list' => [['app' => 'com.example.app']],
]);

it('answers 503 when Apple\'s keys can\'t be read, so Apple sends it again', function () {
    Event::fake([ProviderNotified::class]);
    $body = $this->apple->notification(ProviderNotification::EMAIL_DISABLED);
    $this->apple->down();

    notifyFromApple($body)->assertStatus(503);

    Event::assertNotDispatched(ProviderNotified::class);
});

it('asks Apple once while it can\'t be read, however many notifications come', function () {
    $this->apple->down();
    $asked = fn () => $this->apple->discoveryFetches + $this->apple->keyFetches;

    foreach (range(1, 3) as $stranger) {
        notifyFromApple($this->apple->notification(ProviderNotification::CONSENT_REVOKED))->assertStatus(503);
    }

    expect($asked())->toBe(1);

    $this->travel(Metadata::FAILURE_FOR + 1)->seconds();
    notifyFromApple($this->apple->notification(ProviderNotification::CONSENT_REVOKED))->assertStatus(503);

    expect($asked())->toBe(2);
});

it('answers 503 to one naming a key Apple\'s keys were read for in the last minute, so Apple sends it again', function () {
    Event::fake([ProviderNotified::class]);
    $this->apple->signedWithUnpublishedKey();

    // The keys are read again for it, and don't have it.
    notifyFromApple($this->apple->notification(ProviderNotification::CONSENT_REVOKED))->assertStatus(400);

    // They can't be read again yet, so it can't be checked.
    notifyFromApple($this->apple->notification(ProviderNotification::CONSENT_REVOKED))->assertStatus(503);

    $this->travel(Metadata::REFETCH_EVERY + 1)->seconds();

    notifyFromApple($this->apple->notification(ProviderNotification::CONSENT_REVOKED))->assertStatus(400);

    expect($this->apple->keyFetches)->toBe(3)
        ->and($this->link->fresh()->secret)->toBe('fake-refresh-kept');
    Event::assertNotDispatched(ProviderNotified::class);
});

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
    'earliest integer timestamp' => [fn (FakeIdentityProvider $apple) => $apple->notification(ProviderNotification::CONSENT_REVOKED, claims: ['iat' => PHP_INT_MIN])],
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
