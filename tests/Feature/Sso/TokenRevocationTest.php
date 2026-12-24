<?php

declare(strict_types=1);

use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Queue;
use Keyring\Enums\Assurance;
use Keyring\Exceptions\SsoFailed;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\SingleSignOn;
use Keyring\Models\Authenticator;
use Keyring\Models\SecurityEvent;
use Keyring\Sso\Providers\AppleProvider;
use Keyring\Sso\RevokeProviderToken;
use Keyring\Testing\FakeIdentityProvider;

beforeEach(function () {
    Http::preventStrayRequests();
    Keyring::factors([Password::class, SingleSignOn::class]);

    $this->apple = FakeIdentityProvider::apple()->register('apple');
    reloadRoutes();
    $this->user = taylor();
    $this->link = Authenticator::factory()->sso('apple', '001234.8f2b1c9e0d7a4b6c.0921', AppleProvider::ISSUER)->for($this->user, 'authenticatable')->create();
});

/**
 * Sign in at the fake Apple through the post and back, as the browser does.
 */
function signInWithApple(FakeIdentityProvider $apple): void
{
    signInAtApple($apple)->assertRedirect('/dashboard');
}

it('keeps the refresh token Apple gives at a sign in on the link, encrypted and never shown', function () {
    signInWithApple($this->apple);

    $token = $this->apple->refreshTokens[0];
    $stored = DB::table('keyring_authenticators')->where('id', $this->link->id)->value('secret');

    expect($this->link->fresh()->secret)->toBe($token)
        ->and($stored)->not->toContain($token)
        ->and($this->link->fresh()->toArray())->not->toHaveKey('secret')
        ->and(json_encode(SecurityEvent::query()->get()->toArray()))->not->toContain($token)
        ->and(json_encode(Keyring::factor('sso')->present($this->link->fresh())))->not->toContain($token);
});

it('keeps the newest refresh token, one for each sign in', function () {
    signInWithApple($this->apple);
    Auth::logout();
    signInWithApple($this->apple);

    expect($this->link->fresh()->secret)->toBe($this->apple->refreshTokens[1]);
});

it('keeps no token for a provider that can\'t revoke one', function () {
    $idp = new FakeIdentityProvider()->register('fake');
    $link = Authenticator::factory()->sso('fake')->for($this->user, 'authenticatable')->create();

    $this->get($idp->approve($this->get(route('keyring.sso.redirect', 'fake'))->headers->get('Location')))->assertRedirect('/dashboard');

    expect($link->fresh()->secret)->toBeNull();
});

it('revokes the token at Apple when the user unlinks Apple', function () {
    signInWithApple($this->apple);
    $this->withAssurance(Assurance::AAL1);

    $this->deleteJson(route('keyring.authenticators.destroy', $this->link->id))->assertOk();

    expect($this->apple->revoked)->toBe([$this->apple->refreshTokens[0]]);
});

it('revokes the token when the app removes the link, or the account is deleted', function (Closure $remove) {
    signInWithApple($this->apple);

    $remove($this->user, $this->link->fresh());

    expect($this->apple->revoked)->toBe([$this->apple->refreshTokens[0]])
        ->and(Authenticator::find($this->link->id))->toBeNull();
})->with([
    'the link deleted' => [fn ($user, Authenticator $link) => $link->delete()],
    'the account deleted' => [fn ($user) => $user->forceDelete()],
]);

it('revokes from the queue, encrypted, and retries further apart while Apple fails', function () {
    Queue::fake();
    signInWithApple($this->apple);

    $this->link->fresh()->delete();

    Queue::assertPushed(RevokeProviderToken::class, fn (RevokeProviderToken $job) => $job instanceof ShouldBeEncrypted
        && $job->provider === 'apple'
        && $job->refreshToken === $this->apple->refreshTokens[0]
        && $job->tries === 5
        && $job->backoff() === [60, 300, 1800, 7200]);
    expect($this->apple->revoked)->toBe([]);
});

it('removes the link even when Apple can\'t revoke, and reports it', function () {
    Exceptions::fake();
    signInWithApple($this->apple);
    $this->apple->failRevocation();

    $this->link->fresh()->delete();

    expect(Authenticator::find($this->link->id))->toBeNull()
        ->and($this->apple->revoked)->toBe([]);
    Exceptions::assertReported(fn (SsoFailed $e) => str_contains($e->getMessage(), 'refused to revoke') && ! str_contains($e->getMessage(), $this->apple->refreshTokens[0]));
});

it('revokes once Apple answers again', function () {
    signInWithApple($this->apple);
    $job = new RevokeProviderToken('apple', 'fake-refresh-later');
    $this->apple->failRevocation();

    expect(fn () => $job->handle())->toThrow(SsoFailed::class);

    $this->apple->failRevocation(null);
    $job->handle();

    expect($this->apple->revoked)->toBe(['fake-refresh-later']);
});

it('has nothing to revoke once the provider is no longer configured', function () {
    $job = new RevokeProviderToken('gone', 'fake-refresh-gone');

    $job->handle();
    $job->failed(new RuntimeException('Out of tries.'));

    expect($this->apple->revoked)->toBe([]);
});

it('says when Apple\'s revocation endpoint can\'t be reached', function () {
    Http::fake(['https://appleid.apple.com/auth/revoke' => fn () => throw new ConnectionException('down')]);

    expect(fn () => Keyring::sso()->provider('apple')->revoke('fake-refresh'))->toThrow(SsoFailed::class, 'could not be reached');
});

it('says when Apple refuses a revocation signed with another key', function () {
    config(['keyring.sso.providers.apple.private_key' => FakeIdentityProvider::apple()->privateKey()]);

    expect(fn () => Keyring::sso()->provider('apple')->revoke('fake-refresh'))->toThrow(SsoFailed::class, 'refused to revoke');
});

it('revokes only once the transaction the link went in commits, and not at all when it rolls back', function () {
    signInWithApple($this->apple);

    DB::transaction(function () {
        $this->link->fresh()->delete();

        expect($this->apple->revoked)->toBe([]);
    });

    expect($this->apple->revoked)->toBe([$this->apple->refreshTokens[0]]);

    $again = Authenticator::factory()->sso('apple', 'someone-else', AppleProvider::ISSUER)->for($this->user, 'authenticatable')->create(['secret' => 'fake-refresh-kept']);

    try {
        DB::transaction(function () use ($again): never {
            $again->delete();

            throw new RuntimeException('Rolled back.');
        });
    } catch (RuntimeException) {
    }

    expect($this->apple->revoked)->toBe([$this->apple->refreshTokens[0]])
        ->and(Authenticator::find($again->id))->not->toBeNull();
});

it('checks for a new link on the writer even when the replica still has the old link', function () {
    config(['database.connections.apple_worker' => ['driver' => 'sqlite', 'database' => ':memory:']]);

    DB::usingConnection('apple_worker', function () {
        $connection = DB::connection();
        $replica = new PDO('sqlite::memory:');
        $schema = 'CREATE TABLE keyring_authenticators (factor TEXT, credential_id TEXT)';
        $connection->statement($schema);
        $replica->exec($schema);
        $replica->exec("INSERT INTO keyring_authenticators VALUES ('sso', 'same-account')");
        $connection->setReadPdo($replica);

        new RevokeProviderToken('apple', 'fake-refresh-old', 'same-account')->handle();
        expect($this->apple->revoked)->toBe(['fake-refresh-old']);

        $replica->exec('DELETE FROM keyring_authenticators');
        $connection->table('keyring_authenticators')->insert(['factor' => 'sso', 'credential_id' => 'same-account']);
        new RevokeProviderToken('apple', 'fake-refresh-again', 'same-account')->handle();

        expect($this->apple->revoked)->toBe(['fake-refresh-old']);
    });
});

it('reports an unreadable refresh token and still deletes the account data', function () {
    signInWithApple($this->apple);
    expect($this->user->devices()->count())->toBe(1);
    Exceptions::fake();
    $this->link->getConnection()->table($this->link->getTable())->where('id', $this->link->id)->update(['secret' => 'unreadable']);

    $this->user->delete();

    Exceptions::assertReported(DecryptException::class);
    expect($this->apple->revoked)->toBe([])
        ->and($this->user->authenticators()->count())->toBe(0)
        ->and($this->user->devices()->count())->toBe(0);
});

it('leaves the token alone once the user has linked the same Apple account again', function () {
    Queue::fake();
    signInWithApple($this->apple);
    $credential = $this->link->fresh()->credential_id;
    $this->link->fresh()->delete();

    $job = Queue::pushed(RevokeProviderToken::class)->first();
    expect($job->credentialId)->toBe($credential);

    // The user links it again before a retry of the job runs.
    Authenticator::factory()->sso('apple', '001234.8f2b1c9e0d7a4b6c.0921', AppleProvider::ISSUER)->for($this->user, 'authenticatable')->create();
    $job->handle();

    expect($this->apple->revoked)->toBe([]);
});
