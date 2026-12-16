<?php

declare(strict_types=1);

use Carbon\CarbonInterface;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Keyring\Changes\AuthenticatorChanges;
use Keyring\Enums\Category;
use Keyring\Enums\Confirms;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\SingleSignOn;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\KeyringManager;
use Keyring\Login\Confirming;
use Keyring\Login\Requirement;
use Keyring\Login\Verification;
use Keyring\Models\Authenticator;
use Keyring\Models\SignInChange;
use Keyring\Testing\FakeIdentityProvider;
use Keyring\Tests\Fixtures\SingleSignOn as SingleSignOnOfTheApps;
use Keyring\Tests\Fixtures\User;
use Keyring\UserKeyring;

// Who can do what to an account with which proof. The rule, as a table: no
// part of it needs a database.

/**
 * An account with these sign-in methods, by a name for each: its factor, how
 * many days ago it was added (null for a password that nobody set from a
 * session), and whether the password was typed for it.
 *
 * @param  array<string, array{string, int|null, bool}>  $account
 * @param  int|null  $lost  how many days ago it lost something it counted on
 */
function keyringWith(array $account, ?int $lost = null): UserKeyring
{
    $user = new User(['email' => 'robin@example.com', 'password' => isset($account['password']) ? 'hash' : null]);
    $at = fn (?int $days): ?CarbonInterface => $days === null ? null : now()->subDays($days);

    $stored = collect($account)->except('password')->map(fn (array $method, string $name) => new Authenticator()->forceFill([
        'id' => $name,
        'factor' => ['never' => 'sso', 'gone' => 'sso', 'fresh' => 'sso', 'renamed' => 'sso', 'broken' => 'sso', 'maybe' => 'sso'][$method[0]] ?? $method[0],
        'name' => $name,
        'secret' => $method[0] === 'recovery' ? json_encode(['a code']) : null,
        'meta' => ['provider' => $method[0], 'issuer' => match ($method[0]) {
            'fresh', 'never', 'renamed' => 'https://idp.test',
            'maybe' => 'https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0',
            default => "https://{$method[0]}.example",
        }, ...$method[2] ? [] : [AuthenticatorChanges::ADDED_WITHOUT_PASSWORD => true]],
        'created_at' => $at($method[1]),
    ])->setRelation('authenticatable', $user))->values();

    $change = new SignInChange()->forceFill(['changed_at' => $at($lost), 'password_set_at' => $at($account['password'][1] ?? null)]);

    return new class($user, app(KeyringManager::class), $stored, $change) extends UserKeyring
    {
        /** @param  Collection<int, Authenticator>  $stored */
        public function __construct(User $user, KeyringManager $keyring, Collection $stored, SignInChange $change)
        {
            parent::__construct($user, $keyring);

            $this->stored = $stored;
            $this->change = $change;
        }
    };
}

/**
 * @param  list<string>  $names  with a "*" after the recovery codes', for one that was used in a session which has made these since
 * @return list<Verification>
 */
function provedWith(UserKeyring $keyring, array $names): array
{
    return array_map(function (string $name) use ($keyring) {
        $authenticator = $keyring->all()->first(fn (Authenticator $one) => $one->isVirtual() ? $name === 'password' : $one->id === rtrim($name, '*'));
        $proof = Verification::of($authenticator, authenticatedAt: $authenticator->meta('provider') === 'never' ? Verification::UNKNOWN : null);

        return str_ends_with($name, '*') ? Verification::fromArray([...$proof->toArray(), 'of_replaced_codes' => true]) : $proof;
    }, $names);
}

/** One of the app's own: whoever starts a sign in with it shows that they have something, and no page can ask for it. */
class DoorBadge extends SingleSignOnOfTheApps
{
    public function key(): string
    {
        return 'badge';
    }

    public function categories(Authenticator $authenticator): array
    {
        return [Category::Possession];
    }

    public function authenticators(Authenticatable&Model $user, Collection $stored): Collection
    {
        return $stored->where('factor', 'badge')->values();
    }
}

beforeEach(function () {
    $this->freezeTime();
    Keyring::factors([Password::class, WebAuthn::passkeys(), Totp::class, RecoveryCodes::class, SingleSignOn::class, DoorBadge::class]);

    $idp = new FakeIdentityProvider;
    $idp->register('fresh');
    $idp->register('never', ['freshness' => 'never']);
    // One whose secret is missing, say.
    config(['keyring.sso.providers.broken' => ['driver' => 'oidc', 'issuer' => 'https://broken.example']]);
    // And one of Microsoft's tenants by its domain, which could be any.
    config(['keyring.sso.providers.tenant' => ['driver' => 'microsoft', 'tenant' => 'acme.example', 'client_id' => 'id', 'client_secret' => 'secret']]);
    reloadRoutes();

    $this->policy = fn (UserKeyring $keyring) => $keyring->reachable(Requirement::aal2()->ifEnrolled());
    DB::enableQueryLog();
});

afterEach(fn () => expect(DB::getQueryLog())->toBe([]));

$password = ['password' => ['password', null, true]];
$work = ['work' => ['fresh', 30, true]];
$app = ['app' => ['totp', 30, true]];
$two = [...$password, ...$app];
$vouched = [...$password, 'app' => ['totp', 1, true]];
$unvouched = [...$password, 'new' => ['totp', 1, false]];
$linked = [...$work, 'new' => ['totp', 1, false]];
$key = [...$two, 'new' => ['passkey', 1, false]];
$settled = [...$two, 'new' => ['passkey', 8, false]];
$keys = ['old' => ['passkey', 30, true], 'new' => ['passkey', 1, false]];
$never = ['github' => ['never', 30, true]];
$young = ['work' => ['fresh', 2, false], 'new' => ['totp', 1, false]];
$began = ['github' => ['never', 2, false], 'new' => ['passkey', 1, false]];
$left = ['new' => ['passkey', 3, false]];
$given = ['password' => ['password', 2, true], ...$left];
$second = ['password' => ['password', 2, true], 'new' => ['passkey', 2, false]];
$badge = [...$password, 'badge' => ['badge', 30, true]];

// The account, what was proved, whether that's enough to change it, whether
// it's enough to take away what's new, how many days ago it lost something it
// counted on, and whether it's two factors that count, where that matters.
$proofs = [
    'a password, proved' => [$password, ['password'], true, true],
    'a password, and nothing proved' => [$password, [], false, false],

    'two factors, both' => [$two, ['password', 'app'], true, true],
    'two factors, the password alone' => [$two, ['password'], false, false],
    'two factors, the app alone' => [$two, ['app'], false, false],

    // An app its owner added yesterday, for which they typed the password.
    'vouched for, both' => [$vouched, ['password', 'app'], true, true],
    'vouched for, the password alone' => [$vouched, ['password'], false, false],

    // One that nobody typed the password for.
    'a password and a new app, the password alone' => [$unvouched, ['password'], false, true],
    'a password and a new app, the app alone' => [$unvouched, ['new'], false, false],
    'a password and a new app, both' => [$unvouched, ['password', 'new'], true, true],

    'a provider and a new app, the provider' => [$linked, ['work'], false, true],
    'a provider and a new app, the app alone' => [$linked, ['new'], false, false],
    'a provider and a new app, both' => [$linked, ['work', 'new'], true, true],

    // A key is two factors by itself, so it mustn't be enough by itself.
    'two factors and a new key, the key alone' => [$key, ['new'], false, false],
    'two factors and a new key, the key and the password' => [$key, ['password', 'new'], false, false],
    'two factors and a new key, the two' => [$key, ['password', 'app'], true, true],

    // Nobody noticed it for a week. It counts, and so does what was there.
    'two factors and a key of last week, the two' => [$settled, ['password', 'app'], true, true],
    'two factors and a key of last week, one of the two' => [$settled, ['password'], false, false],
    'two factors and a key of last week, the key' => [$settled, ['new'], true, true],

    'a key and a new one, the old' => [$keys, ['old'], true, true],
    'a key and a new one, the new' => [$keys, ['new'], false, false],

    // Such a provider can't say that someone is there now.
    'a provider that never says when, by itself' => [$never, ['github'], false, true],
    'a provider that never says when, and an app' => [[...$never, ...$app], ['github', 'app'], true, true],
    'a provider that never says when, and the app alone' => [[...$never, ...$app], ['app'], true, true],

    // An account of this week: what it began with is its owner's.
    'a new account and a newer app, what it began with' => [$young, ['work'], false, true],
    'a new account and a newer app, the app' => [$young, ['new'], false, false],
    'a new account and a newer app, both' => [$young, ['work', 'new'], true, true],
    'a new account that began with what can\'t confirm, what was added' => [$began, ['new'], false, false],
    'a new account that began with what can\'t confirm, that' => [$began, ['github'], false, true],

    // Support took what was there before off it.
    'only what was new beside what is gone' => [$left, ['new'], false, false, 2],
    'only what came after what is gone' => [$left, ['new'], true, true, 4],
    'a password, and what was new beside what is gone' => [[...$password, ...$left], ['password'], false, true, 2],
    // And set a password, or gave them something else, in that second.
    'a password that support set, that' => [$given, ['password'], false, true, 2],
    'a password that support set, what was new beside the one before' => [$given, ['new'], false, false, 2],
    'a password that support set beside an old app, both' => [[...$given, ...$app], ['password', 'app'], true, true, 2, true],
    'a password that support set beside an old app, what was new' => [[...$given, ...$app], ['new'], false, false, 2],
    'a password that support set, what somebody added that second' => [$second, ['new'], false, false, 2],
    'a password that support set in the second that somebody added something' => [$second, ['password'], false, true, 2],
    'something else that support gave them' => [['given' => ['passkey', 2, false]], ['given'], true, true, 2, true],
    'what was there for longer than that' => [['old' => ['passkey', 30, true], ...$left], ['old'], true, true, 2],

    // It can't sign anyone in, so the account didn't begin with it.
    'a provider that\'s gone and a password of this week, the password' => [['work' => ['gone', 30, true], 'password' => ['password', 6, false]], ['password'], true, true],
    'a provider that\'s gone and a password of this week, what came after' => [['work' => ['gone', 30, true], 'password' => ['password', 6, false], 'new' => ['passkey', 1, false]], ['new'], false, false],

    // A recovery code of a new set stands in for a lost factor, beside another.
    'two factors and new codes, the password and a code' => [[...$two, 'codes' => ['recovery', 1, true]], ['password', 'codes'], true, true],
    'two factors and new codes, a code alone' => [[...$two, 'codes' => ['recovery', 1, true]], ['codes'], false, false],
    'a provider that never says when, an app and new codes, a code alone' => [[...$never, ...$app, 'codes' => ['recovery', 1, true]], ['codes'], false, false],

    // Someone who lost their phone, and made other codes after using one.
    'new codes, and one of the set before' => [[...$never, ...$app, 'codes' => ['recovery', 0, true]], ['github', 'codes*'], true, true, null, true],
    'new codes, and one of those' => [[...$never, ...$app, 'codes' => ['recovery', 0, true]], ['github', 'codes'], false, true],

    // A provider that has another name in the config by now is the same one.
    // One that can't be built is there, though nobody is sent to it: what
    // was proved there before ends things for as long as any proof does.
    'a provider under another name, that' => [['work' => ['renamed', 30, true], ...$left], ['work'], false, true],
    'a provider under another name, what came after' => [['work' => ['renamed', 30, true], ...$left], ['new'], false, false],
    'a provider that can\'t be built, that' => [['work' => ['broken', 30, true], ...$left], ['work'], false, true],
    'a provider that can\'t be built, and nothing proved' => [['work' => ['broken', 30, true], ...$left], [], false, false],
    'a provider that nobody can say is there, what came after' => [['work' => ['maybe', 30, true], ...$left], ['new'], false, false],
    'a provider that can\'t be built, what came after' => [['work' => ['broken', 30, true], ...$left], ['new'], false, false],

    // One of a factor that the app doesn't have any more can't be checked,
    // so nothing is changed. It mustn't keep the owner from ending things.
    'a factor the app dropped, and the password' => [[...$password, 'gone' => ['dropped', 1, false]], ['password'], false, true],
    'a factor the app dropped, and nothing proved' => [[...$password, 'gone' => ['dropped', 1, false]], [], false, false],
    'a factor the app dropped long ago, and two others' => [[...$two, 'gone' => ['dropped', 30, true]], ['password', 'app'], false, true],

    // What the confirm page can't ask for isn't waited for.
    'a way in that no page can ask for, and the password' => [$badge, ['password'], true, true],
    'a way in that no page can ask for, and nothing proved' => [$badge, [], false, false],
    'a way in that no page can ask for beside a new app, the password alone' => [[...$badge, 'new' => ['totp', 1, false]], ['password'], false, true],

    // A level can come from something new. Somebody else's account takes two
    // factors that count.
    'an administrator with two factors' => [$two, ['password', 'app'], true, true, null, true],
    'an administrator with a passkey' => [['old' => ['passkey', 30, true]], ['old'], true, true, null, true],
    'an administrator with a new app beside a provider' => [[...$linked, 'codes' => ['recovery', 1, true]], ['work', 'new'], true, true, null, false],
    'an administrator with one of its recovery codes' => [[...$linked, 'codes' => ['recovery', 1, true]], ['work', 'codes'], false, true, null, false],
    'an administrator with an old recovery code' => [[...$two, 'codes' => ['recovery', 30, true]], ['password', 'codes'], true, true, null, true],
];

it('knows what a proof is good for', function (array $account, array $proved, bool $mayChange, bool $mayTakeAway, ?int $lost = null, ?bool $reachesTwo = null) {
    $keyring = keyringWith($account, $lost);
    $confirming = new Confirming($keyring);
    $policy = ($this->policy)($keyring);
    $verifications = provedWith($keyring, $proved);
    $recent = $confirming->requirement($policy);
    $ever = $confirming->requirement($policy, recently: false);

    // StepUp keeps the full check closed beside a factor it can't check.
    $checksEvery = $keyring->unregistered() === [];

    expect($checksEvery && $confirming->isMet($recent, $verifications, Confirms::Change))->toBe($mayChange)
        ->and($confirming->isMet($recent, $verifications, Confirms::TakeAway) || $confirming->isMet($ever, $verifications, Confirms::TakeAway))->toBe($mayTakeAway);

    // Whoever can't yet is offered what's missing, or told that there's nothing.
    if ($checksEvery) {
        expect($confirming->options($recent, $verifications, Confirms::Change)->isNotEmpty())->toBe(! $mayChange && $confirming->isPossible($recent));
    }

    if ($reachesTwo !== null) {
        expect($confirming->isMet(Requirement::aal2(), $verifications, Confirms::Level))->toBe($reachesTwo);
    }
})->with($proofs);

it('offers what gets them there', function (array $account) {
    $keyring = keyringWith($account);
    $confirming = new Confirming($keyring);

    foreach ([[Confirms::Change, true], [Confirms::TakeAway, true], [Confirms::TakeAway, false]] as [$for, $recently]) {
        $requirement = $confirming->requirement(($this->policy)($keyring), $recently);
        $proved = [];

        while (($options = $confirming->options($requirement, $proved, $for))->isNotEmpty()) {
            $proved[] = provedWith($keyring, [$options->first()->id ?? 'password'])[0];
            expect(count($proved))->toBeLessThan(5);
        }

        expect($confirming->isMet($requirement, $proved, $for))->toBe($confirming->isPossible($requirement));
    }
})->with(array_map(fn (array $proof) => [$proof[0]], $proofs));

it('asks for no key in particular, unless the policy does', function () {
    $keyring = keyringWith(['bound' => ['passkey', 30, true], 'synced' => ['passkey', 30, true]]);
    $keyring->find('synced')->withMeta('backup_eligible', true);
    $keyring->find('bound')->withMeta('backup_eligible', false);
    $confirming = new Confirming($keyring);
    $synced = provedWith($keyring, ['synced']);

    expect($confirming->isMet($confirming->requirement(($this->policy)($keyring)), $synced, Confirms::Change))->toBeTrue()
        ->and($confirming->isMet($confirming->requirement(Requirement::aal2()->deviceBound()), $synced, Confirms::Change))->toBeFalse();
});

it('keeps what a reset or a removal would leave on something new apart', function (array $account, array $goes) {
    expect(keyringWith($account)->goesWithReset(3600)->pluck('id')->sort()->values()->all())->toBe($goes);

    // Nothing is new for an app that turned that off.
    config(['keyring.authenticator_changes.established_after' => 0]);
    expect(keyringWith($account)->goesWithReset(3600))->toBeEmpty();
})->with([
    'the second factor of this week, with its codes' => [[...$vouched, 'codes' => ['recovery', 1, true]], ['app', 'codes']],
    'a passkey of this week' => [[...$password, 'new' => ['passkey', 1, true]], ['new']],
    'a passkey beside an older one, as it signs in by itself' => [$key, ['new']],
    'no other second factor beside an older one' => [[...$two, 'new' => ['totp', 1, false], 'codes' => ['recovery', 1, true]], []],
    'what\'s new of a factor the app dropped' => [[...$two, 'gone' => ['dropped', 1, false]], ['gone']],
    'nothing older of one' => [[...$two, 'gone' => ['dropped', 30, true]], []],
    'nothing older' => [[...$two, 'codes' => ['recovery', 30, true]], []],
    'new codes stay with an older factor' => [[...$two, 'codes' => ['recovery', 1, true]], []],
    'a provider, which goes by itself' => [[...$password, 'work' => ['fresh', 1, true]], []],
]);

it('knows when something new would have to take a lost method\'s place', function (array $account, string $lost, bool $held) {
    $keyring = keyringWith($account);
    $left = $lost === 'password' ? $keyring->withoutPassword() : $keyring->without($keyring->find($lost));

    expect($keyring->wouldRestOnNew($left))->toBe($held);
})->with([
    'the only way in' => [$keys, 'old', true],
    'the only second factor' => [$key, 'app', true],
    'one of two that count' => [$settled, 'app', false],
    'the last second factor, with nothing new' => [$two, 'app', false],
    'the password, beside a new key' => [[...$password, 'new' => ['passkey', 1, false]], 'password', true],
]);

it('knows what\'s a loss, and when that says something of what stays', function (array $account, ?int $lost, string $goes, bool $isLoss, bool $saysWhatsNew) {
    $keyring = keyringWith($account, $lost);
    $gone = $keyring->all()->first(fn (Authenticator $one) => $one->isVirtual() ? $goes === 'password' : $one->id === $goes);

    expect($keyring->countsOn($gone))->toBe($isLoss)
        ->and($isLoss && ! $keyring->restsOnWhatItBeganWith($gone))->toBe($saysWhatsNew);
})->with([
    'a provider' => [[...$work, ...$left], null, 'work', true, true],
    // It goes like one that works, or what came after would be what's left.
    'a provider that can\'t be built' => [['work' => ['broken', 30, true], ...$left], null, 'work', true, true],
    'a provider that nobody can say is there' => [['work' => ['maybe', 30, true], ...$left], null, 'work', true, true],
    'a provider the app dropped' => [['work' => ['gone', 30, true], ...$left], null, 'work', false, false],
    'something new' => [[...$work, ...$left], null, 'new', false, false],
    'an app beside an old password' => [$two, null, 'app', true, true],
    // The password, or the provider, is all there is to go on, and stays.
    'an app beside a password that support set' => [[...$given, ...$app], 2, 'app', true, false],
    'that password' => [[...$given, ...$app], 2, 'password', true, true],
    'the codes of a new account with a provider' => [[...$young, 'codes' => ['recovery', 1, true]], null, 'codes', true, false],
    // It was new beside what goes, whoever set it.
    'a provider beside a password of this week' => [[...$work, 'password' => ['password', 1, false]], null, 'work', true, true],
]);

it('takes the current password, unless it may be somebody else\'s', function (array $account, bool $takes) {
    expect(keyringWith($account)->takesCurrentPassword())->toBe($takes);
})->with([
    'one nobody set from a session' => [$password, true],
    'one of this week beside an older provider' => [[...$work, 'password' => ['password', 1, false]], false],
    'one of last week' => [[...$work, 'password' => ['password', 8, false]], true],
    'the only one there is' => [['work' => ['gone', 30, true], 'password' => ['password', 6, false]], true],
    'none' => [$work, false],
]);
