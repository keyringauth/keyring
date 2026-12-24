<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Keyring\Enums\Assurance;
use Keyring\Enums\Purpose;
use Keyring\Events\FactorFailed;
use Keyring\Events\RecoveryCodeUsed;
use Keyring\Facades\Keyring;
use Keyring\Login\Attempt;
use Keyring\Models\Authenticator;
use Keyring\Models\SecurityEvent;

/*
 * Recovery codes another package kept only as password hashes, as
 * Filament does: nobody has the plain codes, so the hashes themselves are
 * imported, and each code is checked with password_verify().
 */

const IMPORTED = ['aBcDeFgHi1-JkLmNoPqR2', 'sTuVwXyZa3-bCdEfGhIj4'];

beforeEach(function () {
    $this->user = taylor();
    $this->attempt = Attempt::start(Purpose::Login, $this->user);
});

function bcryptOf(string $code): string
{
    return password_hash($code, PASSWORD_BCRYPT, ['cost' => 4]);
}

/**
 * A set of imported codes, beside any of Keyring's own.
 *
 * @param  list<string>  $hashes
 * @param  list<string>  $codes
 */
function importedSet(array $hashes, array $codes = []): Authenticator
{
    $factor = Keyring::factor('recovery');

    return Authenticator::factory()->for(test()->user, 'authenticatable')->create([
        'factor' => 'recovery',
        'name' => 'Recovery codes',
        'secret' => json_encode([...json_decode($factor->secretForHashes($hashes)), ...json_decode($factor->secretFor($codes))]),
    ]);
}

function useCode(Authenticator $set, string $code): bool
{
    return Keyring::factor('recovery')->verify(test()->attempt, $set, Request::create('/', 'POST', ['code' => $code])) !== null;
}

function codesLeft(Authenticator $set): int
{
    return Keyring::factor('recovery')->present($set->fresh())['remaining'];
}

it('takes an imported code once', function () {
    $set = importedSet(array_map(bcryptOf(...), IMPORTED));

    expect(useCode($set->fresh(), IMPORTED[0]))->toBeTrue()
        ->and(codesLeft($set))->toBe(1)
        // Still a JSON list, which the Go and Rust ports read too.
        ->and($set->fresh()->secret)->toStartWith('["$2y$')
        ->and($set->fresh()->meta('code_used_at'))->not->toBeNull()
        ->and(useCode($set->fresh(), IMPORTED[0]))->toBeFalse()
        ->and(useCode($set->fresh(), IMPORTED[1]))->toBeTrue()
        ->and(codesLeft($set))->toBe(0)
        ->and($set->fresh()->factor()->categories($set->fresh()))->toBe([]);
});

it('refuses a wrong code, and leaves the set as it was', function (string $code) {
    $set = importedSet(array_map(bcryptOf(...), IMPORTED));
    $before = $set->fresh()->getRawOriginal('secret');

    expect(useCode($set->fresh(), $code))->toBeFalse()
        ->and($set->fresh()->getRawOriginal('secret'))->toBe($before);
})->with([
    'another code' => ['aBcDeFgHi1-JkLmNoPqR3'],
    'its case changed' => ['abcdefghi1-jklmnopqr2'],
    'one of Keyring\'s form' => ['aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aa'],
    'nothing' => [''],
    'a hash from the set' => fn () => bcryptOf(IMPORTED[0]),
]);

it('takes an imported code as it was shown, whatever its form, with the spaces around it left out', function () {
    $set = importedSet([bcryptOf('correct horse'), bcryptOf('12345-67890')]);

    expect(useCode($set->fresh(), " 12345-67890\n"))->toBeTrue()
        ->and(useCode($set->fresh(), 'correct-horse'))->toBeFalse()
        ->and(useCode($set->fresh(), 'correct horse'))->toBeTrue();
});

// Each request loads the set before either saves it.
it('takes an imported code once even when two requests race', function () {
    $id = importedSet(array_map(bcryptOf(...), IMPORTED))->id;
    [$first, $second, $third] = [Authenticator::find($id), Authenticator::find($id), Authenticator::find($id)];

    expect(useCode($first, IMPORTED[0]))->toBeTrue()
        ->and(useCode($second, IMPORTED[0]))->toBeFalse()
        ->and(useCode($third, IMPORTED[1]))->toBeTrue()
        ->and(codesLeft($first))->toBe(0);
});

it('checks the slow hashes before it locks the row, so a wrong code never holds it', function () {
    $set = importedSet(array_map(bcryptOf(...), IMPORTED))->fresh();
    $queries = [];
    DB::listen(function ($query) use (&$queries) {
        $queries[] = $query->sql;
    });

    expect(useCode($set, 'aBcDeFgHi1-JkLmNoPqR3'))->toBeFalse()
        ->and($queries)->toBe([]);
});

it('keeps imported codes and Keyring\'s own in one set', function () {
    $own = 'aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aa';
    $fortify = 'zBcDeFgHi1-JkLmNoPqR2';
    $set = importedSet(array_map(bcryptOf(...), IMPORTED), [$own, $fortify]);

    expect(codesLeft($set))->toBe(4)
        ->and(useCode($set->fresh(), strtoupper($own)))->toBeTrue()
        ->and(useCode($set->fresh(), IMPORTED[1]))->toBeTrue()
        ->and(useCode($set->fresh(), $own))->toBeFalse()
        ->and(useCode($set->fresh(), IMPORTED[1]))->toBeFalse()
        ->and(codesLeft($set))->toBe(2)
        ->and(useCode($set->fresh(), $fortify))->toBeTrue()
        ->and(useCode($set->fresh(), IMPORTED[0]))->toBeTrue()
        ->and(codesLeft($set))->toBe(0);
});

it('keeps imported codes working after APP_KEY is rotated', function () {
    $set = importedSet([bcryptOf(IMPORTED[0])]);
    config(['app.previous_keys' => [config('app.key')], 'app.key' => 'base64:'.base64_encode(random_bytes(32))]);

    expect(useCode($set->fresh(), IMPORTED[0]))->toBeTrue();
});

it('imports every hash password_hash() makes, and bcrypt as other languages write it', function (string $hash) {
    expect(useCode(importedSet([$hash])->fresh(), IMPORTED[0]))->toBeTrue();
})->with([
    'bcrypt' => fn () => bcryptOf(IMPORTED[0]),
    'bcrypt as $2a$' => fn () => '$2a$'.substr(bcryptOf(IMPORTED[0]), 4),
    'bcrypt as $2b$' => fn () => '$2b$'.substr(bcryptOf(IMPORTED[0]), 4),
    'argon2i' => fn () => password_hash(IMPORTED[0], PASSWORD_ARGON2I, ['memory_cost' => 1024, 'time_cost' => 1]),
    'argon2id' => fn () => password_hash(IMPORTED[0], PASSWORD_ARGON2ID, ['memory_cost' => 1024, 'time_cost' => 1]),
]);

it('keeps a hash that is there twice once, and makes a list of what array_filter() left', function () {
    [$first, $second] = [bcryptOf(IMPORTED[0]), bcryptOf(IMPORTED[1])];

    expect(Keyring::factor('recovery')->secretForHashes([1 => $first, 3 => $second, 4 => $first]))
        ->toBe(json_encode([$first, $second]));
});

it('refuses to import anything but a password hash', function (string $hash) {
    Keyring::factor('recovery')->secretForHashes([bcryptOf(IMPORTED[0]), $hash]);
})->with([
    'a plain code' => ['aBcDeFgHi1-JkLmNoPqR2'],
    'a fast hash' => fn () => hash('sha256', IMPORTED[0]),
    'a hash crypt() makes with MD5' => ['$1$rasmusle$rISCgZzpwk3UhDidwXvin0'],
    'a bcrypt hash cut short' => fn () => substr(bcryptOf(IMPORTED[0]), 0, 59),
    'an Argon2id hash cut short' => fn () => substr(password_hash(IMPORTED[0], PASSWORD_ARGON2ID, ['memory_cost' => 1024, 'time_cost' => 1]), 0, -1),
    'an Argon2 hash in name only' => ['$argon2id$garbage'],
    'a bcrypt hash with a line after it' => fn () => bcryptOf(IMPORTED[0])."\n",
    'a bcrypt hash with a cost it has no such thing as' => fn () => '$2y$99$'.substr(bcryptOf(IMPORTED[0]), 7),
    'nothing' => [''],
])->throws(InvalidArgumentException::class, 'Keyring only imports recovery codes hashed with password_hash()');

describe('at sign in', function () {
    beforeEach(function () {
        Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
        $this->set = importedSet(array_map(bcryptOf(...), IMPORTED));
        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
    });

    it('signs in with an imported code once, on record as any other', function () {
        $events = [];
        Event::listen(RecoveryCodeUsed::class, function (RecoveryCodeUsed $event) use (&$events) {
            $events[] = $event->remaining;
        });

        $this->postJson(route('keyring.login.verify', 'recovery'), ['code' => IMPORTED[0]])->assertOk();
        $this->assertAuthenticatedAs($this->user);

        expect($events)->toBe([1])
            ->and(SecurityEvent::query()->where('type', 'recovery_code_used')->sole()->meta)->toBe(['remaining' => 1]);

        $this->post('/logout');
        $this->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
        $this->postJson(route('keyring.login.verify', 'recovery'), ['code' => IMPORTED[0]])
            ->assertUnprocessable()->assertJsonValidationErrors('code');
        $this->assertGuest();
    });

    it('counts wrong codes against the same limits', function () {
        config(['keyring.limits.per_account' => 2]);
        $failed = 0;
        Event::listen(FactorFailed::class, function () use (&$failed) {
            $failed++;
        });

        $this->postJson(route('keyring.login.verify', 'recovery'), ['code' => 'wrong-one'])->assertUnprocessable();
        $this->postJson(route('keyring.login.verify', 'recovery'), ['code' => 'wrong-two'])->assertUnprocessable();
        // Refused before it's checked, so the right one is still unused.
        $this->postJson(route('keyring.login.verify', 'recovery'), ['code' => IMPORTED[0]])->assertTooManyRequests();

        expect($failed)->toBe(2)->and(codesLeft($this->set))->toBe(2);
        $this->assertGuest();
    });
});

it('replaces an imported set with Keyring\'s own codes when the user makes new ones', function () {
    Authenticator::factory()->totp()->for($this->user, 'authenticatable')->create();
    $set = importedSet(array_map(bcryptOf(...), IMPORTED));
    $this->actingAs($this->user)->withAssurance(Assurance::AAL2);

    $codes = $this->postJson(route('keyring.authenticators.store', 'recovery'))->assertOk()->json('enrollment.codes');
    $this->postJson(route('keyring.authenticators.confirm', 'recovery'))->assertOk();

    $new = $this->user->keyring->refresh()->of('recovery')->sole();

    expect($set->fresh())->toBeNull()
        ->and($codes)->each->toMatch('/^[a-z2-7]{4}(-[a-z2-7]{4}){5}-[a-z2-7]{2}$/')
        ->and(useCode($new->fresh(), IMPORTED[0]))->toBeFalse()
        ->and(useCode($new->fresh(), $codes[0]))->toBeTrue();
});
