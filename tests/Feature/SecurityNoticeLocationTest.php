<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification as BaseNotification;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Notification;
use Keyring\Contracts\LocatesIps;
use Keyring\Events\CloneSuspected;
use Keyring\Events\PasswordChanged;
use Keyring\Facades\Keyring;
use Keyring\KeyringManager;
use Keyring\Models\Authenticator;
use Keyring\Notifications\NewDevice;
use Keyring\Notifications\PasswordChanged as PasswordChangedNotice;
use Keyring\Notifications\SecurityNotice;
use Keyring\Testing\FakeLocator;

beforeEach(function () {
    Notification::fake();
    $this->user = taylor();
});

/**
 * Sign in from a browser the account hasn't used, and give back the new
 * device notice that sends.
 */
function noticeOfNewSignIn(): NewDevice
{
    test()->withHeader('User-Agent', FIREFOX)
        ->post('/login', ['email' => 'taylor@example.com', 'password' => 'password'])
        ->assertRedirect('/dashboard');

    return Notification::sent(test()->user, NewDevice::class)->sole();
}

it('says where a sign in came from, as near the town the locator gave', function () {
    app()->instance(LocatesIps::class, new FakeLocator(['city' => 'Leeds', 'region' => 'England', 'country' => 'GB', 'latitude' => 53.8, 'longitude' => -1.55]));

    $notice = noticeOfNewSignIn();
    $mail = renderedMail($notice->toMail($this->user));

    expect($notice->location)->toBe(['city' => 'Leeds', 'region' => 'England', 'country' => 'GB'])
        ->and($notice->place())->toBe('near Leeds, United Kingdom')
        ->and($mail['text'])->toContain("Device: Firefox on Windows\n\nLocation: near Leeds, United Kingdom\n\nIP address: 127.0.0.1")
        ->and($mail['html'])->toContain('Location: near Leeds, United Kingdom');
});

it('puts only the town, region and country on the queue, whatever else the locator gives', function () {
    // The timestamp can contain the same digits as the latitude.
    $this->travelTo(now()->setTime(12, 34, 53, 800000));

    app()->instance(LocatesIps::class, new class implements LocatesIps
    {
        public function locate(Request $request): array
        {
            return ['city' => 'Leeds', 'country' => 'GB', 'latitude' => 53.8, 'longitude' => -1.55, 'postcode' => 'LS1 4DY', 'region' => ['not' => 'text']];
        }
    });

    $notice = noticeOfNewSignIn();
    $queued = serialize($notice);
    $expected = ['city' => 'Leeds', 'country' => 'GB'];

    expect($notice->location)->toBe($expected)
        ->and(unserialize($queued)->location)->toBe($expected);

    foreach (['latitude', 'longitude', 'postcode', 'LS1 4DY', serialize(53.8), serialize(-1.55), serialize('53.8'), serialize('-1.55')] as $private) {
        expect($queued)->not->toContain($private);
    }
});

it('leaves out blank parts of a location, and a location with nothing else', function (array $located, ?array $kept) {
    app()->instance(LocatesIps::class, new class($located) implements LocatesIps
    {
        public function __construct(protected array $location) {}

        public function locate(Request $request): array
        {
            return $this->location;
        }
    });

    $notice = noticeOfNewSignIn();

    expect($notice->location)->toBe($kept)
        ->and(unserialize(serialize($notice))->location)->toBe($kept);
})->with([
    'an empty city' => [['city' => '', 'region' => "\t ", 'country' => 'GB'], ['country' => 'GB']],
    'only blank parts' => [['city' => '', 'country' => ' '], null],
    'Cloudflare\'s Tor country' => [['country' => 'T1'], null],
]);

it('says only the country when that is all the locator knows', function () {
    app()->instance(LocatesIps::class, new FakeLocator(['country' => 'GB']));

    $notice = noticeOfNewSignIn();

    expect($notice->place())->toBe('United Kingdom')
        ->and(renderedMail($notice->toMail($this->user))['text'])->toContain('Location: United Kingdom');
});

it('says nothing of where a sign in came from when nothing placed it', function (?Closure $locator) {
    if ($locator !== null) {
        app()->instance(LocatesIps::class, $locator());
    }

    $notice = noticeOfNewSignIn();

    expect($notice->location)->toBeNull()
        ->and($notice->place())->toBeNull()
        ->and(renderedMail($notice->toMail($this->user))['text'])->not->toContain('Location')->toContain('IP address: 127.0.0.1');
})->with([
    'no locator' => [null],
    'a locator that can\'t place it' => [fn () => new class implements LocatesIps
    {
        public function locate(Request $request): ?array
        {
            return null;
        }
    }],
    'a locator with only coordinates' => [fn () => new class implements LocatesIps
    {
        public function locate(Request $request): array
        {
            return ['latitude' => 53.8, 'longitude' => -1.55];
        }
    }],
]);

it('still sends the email, without a location, when the locator throws, and reports it once', function () {
    Exceptions::fake();
    app()->instance(LocatesIps::class, new class implements LocatesIps
    {
        public function locate(Request $request): ?array
        {
            throw new RuntimeException('GeoIP database missing');
        }
    });

    $notice = noticeOfNewSignIn();

    expect($notice->location)->toBeNull()
        ->and(renderedMail($notice->toMail($this->user))['text'])->not->toContain('Location');
    Exceptions::assertReportedCount(1);
    Exceptions::assertReported(fn (RuntimeException $e) => $e->getMessage() === 'GeoIP database missing');
});

it('leaves out the IP address the app keeps none of, as it does everywhere else', function () {
    Keyring::recordIpsUsing(fn (Request $request) => null);
    app()->instance(LocatesIps::class, new FakeLocator(['country' => 'GB']));

    $notice = noticeOfNewSignIn();

    expect($notice->ip)->toBeNull()
        ->and(renderedMail($notice->toMail($this->user))['text'])->not->toContain('IP address')->toContain('Location: United Kingdom');
});

it('names a country in English from Keyring\'s own table, the one every port shares', function (string $code, string $name) {
    expect(new NewDevice(when: 'now', location: ['country' => $code])->place())->toBe($name);
})->with([
    'GB' => ['GB', 'United Kingdom'],
    'US' => ['US', 'United States'],
    'a code in lowercase' => ['gb', 'United Kingdom'],
    'North Macedonia, which older ICU calls Macedonia' => ['MK', 'North Macedonia'],
    'Eswatini, which older ICU calls Swaziland' => ['SZ', 'Eswatini'],
    'Türkiye, which older ICU calls Turkey' => ['TR', 'Türkiye'],
    'Kosovo, which has no ISO code of its own' => ['XK', 'Kosovo'],
    'a code nobody knows' => ['QQ', 'QQ'],
]);

it('names the country in the language the email is in', function () {
    app()->setLocale('nl');

    expect(new NewDevice(when: 'now', location: ['city' => 'Leeds', 'country' => 'gb'])->place())->toBe('near Leeds, Verenigd Koninkrijk');
});

it('says the place in Keyring\'s English when the app\'s language has no line for it, whatever handles missing keys', function (?Closure $missing) {
    app()->setLocale('nl');
    app('translator')->setFallback('de');
    app('translator')->handleMissingKeysUsing($missing);

    try {
        expect(new NewDevice(when: 'now', location: ['city' => 'Leeds', 'country' => 'GB'])->place())->toBe('near Leeds, Verenigd Koninkrijk')
            ->and(new NewDevice(when: 'now', location: ['city' => 'Leeds'])->place())->toBe('near Leeds');

        app('translator')->addLines(['keyring.near_in' => 'bij :place, :country'], 'nl', 'keyring');

        expect(new NewDevice(when: 'now', location: ['city' => 'Leeds', 'country' => 'GB'])->place())->toBe('bij Leeds, Verenigd Koninkrijk');
    } finally {
        app('translator')->handleMissingKeysUsing(null);
    }
})->with([
    'missing keys left alone' => [null],
    'missing keys handled' => [fn () => fn (string $key) => "[missing {$key}]"],
]);

it('says the place as the locator gave it when it is no country code', function (array $location, ?string $place) {
    expect(new NewDevice(when: 'now', location: $location)->place())->toBe($place);
})->with([
    'a country name' => [['country' => 'England'], 'England'],
    'a region and no country' => [['region' => 'Yorkshire', 'country' => ' '], 'near Yorkshire'],
    'a code nobody knows' => [['country' => 'T1'], 'T1'],
    'only coordinates' => [['latitude' => 53.8, 'longitude' => -1.55], null],
]);

it('shows a place from the locator as plain text, cut to one line', function () {
    app()->instance(LocatesIps::class, new FakeLocator(['city' => "<b>Leeds\n\nnext", 'country' => 'GB']));

    $notice = noticeOfNewSignIn();
    $mail = renderedMail($notice->toMail($this->user));

    expect($notice->location['city'])->toBe('<b>Leeds next')
        ->and($mail['html'])->not->toContain('<b>Leeds')->toContain('Location: near &lt;b&gt;Leeds next, United Kingdom')
        ->and($mail['text'])->toContain('Location: near <b>Leeds next, United Kingdom');
});

it('leaves out a part of a location that doesn\'t look like a place', function (array $located, ?array $kept) {
    app()->instance(LocatesIps::class, new class($located) implements LocatesIps
    {
        public function __construct(protected array $location) {}

        public function locate(Request $request): array
        {
            return $this->location;
        }
    });

    $notice = noticeOfNewSignIn();

    expect($notice->location)->toBe($kept);
})->with([
    'a city past 64 characters' => [['city' => str_repeat('a', 600), 'country' => 'GB'], ['country' => 'GB']],
    'a city of exactly 64' => [['city' => str_repeat('a', 64)], ['city' => str_repeat('a', 64)]],
    'a link' => [['city' => '[Leeds](https://evil.example/l)', 'country' => 'GB'], ['country' => 'GB']],
    'a domain' => [['city' => 'evil.example', 'region' => 'Leeds'], ['region' => 'Leeds']],
    'an address' => [['region' => 'me@evil', 'country' => 'GB'], ['country' => 'GB']],
    'a colon' => [['city' => 'call:me', 'country' => 'GB'], ['country' => 'GB']],
    'a dot that ends a word' => [['city' => 'St. Albans'], ['city' => 'St. Albans']],
    'a country that isn\'t a two-letter code' => [['city' => 'Leeds', 'country' => 'England'], ['city' => 'Leeds']],
    'a three-letter country' => [['country' => 'GBR'], null],
]);

it('leaves control and formatting characters out of a place, but the zero-width joiners', function () {
    app()->instance(LocatesIps::class, new FakeLocator(['city' => "Lee\u{202E}ds\u{0007}\u{200B}", 'region' => "Ab\u{200C}c\u{200D}d", 'country' => 'GB']));

    $notice = noticeOfNewSignIn();

    expect($notice->location)->toBe(['city' => 'Leeds', 'region' => "Ab\u{200C}c\u{200D}d", 'country' => 'GB'])
        ->and(renderedMail($notice->toMail($this->user))['text'])->not->toContain("\u{202E}");
});

it('gives the location to the app\'s own templates', function () {
    app()->instance(LocatesIps::class, new FakeLocator(['city' => 'Leeds', 'country' => 'GB']));
    SecurityNotice::toMailUsing(fn (SecurityNotice $notice, object $notifiable) => new MailMessage()
        ->line("Seen {$notice->place()} ({$notice->location['country']})."));

    try {
        $mail = noticeOfNewSignIn()->toMail($this->user);
    } finally {
        SecurityNotice::toMailUsing(null);
    }

    expect(renderedMail($mail)['text'])->toContain('Seen near Leeds, United Kingdom (GB).');
});

it('gives the location to the app\'s own notification when it takes one, and builds one that doesn\'t as before', function () {
    app()->instance(LocatesIps::class, new FakeLocator(['country' => 'GB']));
    Keyring::notifications(['new_device' => NewDeviceWithLocation::class, 'password_changed' => PasswordChangedWithoutLocation::class]);

    $this->withHeader('User-Agent', FIREFOX)->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);

    Notification::assertSentTo($this->user, NewDeviceWithLocation::class, fn (NewDeviceWithLocation $notice) => $notice->location === ['country' => 'GB']);
    expect(Keyring::requiredNotification('password_changed', ['when' => 'now', 'location' => ['country' => 'GB']]))->toBeInstanceOf(PasswordChangedWithoutLocation::class);
});

it('asks the locator nothing for a notice that is off', function () {
    $locator = new class implements LocatesIps
    {
        public int $calls = 0;

        public function locate(Request $request): array
        {
            $this->calls++;

            return ['country' => 'GB'];
        }
    };
    app()->instance(LocatesIps::class, $locator);
    Keyring::notifications(['password_changed' => null]);

    // clone_suspected is off until the app turns it on.
    CloneSuspected::dispatch(Authenticator::factory()->passkey()->for($this->user, 'authenticatable')->create());
    PasswordChanged::dispatch($this->user);

    expect($locator->calls)->toBe(0);
    Notification::assertNothingSent();

    sendNotifications(['password_changed']);
    PasswordChanged::dispatch($this->user);

    expect($locator->calls)->toBe(1);
    Notification::assertSentTo($this->user, PasswordChangedNotice::class, fn (PasswordChangedNotice $notice) => $notice->place() === 'United Kingdom');
});

it('still renders every security email, with a location and without', function (string $type, ?array $location) {
    sendNotifications();
    $notice = Keyring::requiredNotification($type, ['when' => 'Monday', 'device' => 'Firefox on Windows', 'ip' => '127.0.0.1', 'location' => $location, 'name' => 'YubiKey', 'remaining' => 3, 'reasons' => 'Testing.', 'url' => 'https://example.com/x']);

    $text = renderedMail($notice->toMail($this->user))['text'];

    expect($text)->toContain($notice->intro())->toContain('When: Monday')->toContain('Device: Firefox on Windows')->toContain('IP address: 127.0.0.1');

    $location === null
        ? expect($text)->not->toContain('Location')
        : expect($text)->toContain("Device: Firefox on Windows\n\nLocation: United Kingdom\n\nIP address: 127.0.0.1");
})->with(array_slice(KeyringManager::NOTIFICATIONS, 0, 12))->with([
    'located' => [['country' => 'GB']],
    'not located' => [null],
]);

/**
 * An app's own notification that shows where the sign in was.
 */
class NewDeviceWithLocation extends BaseNotification
{
    public function __construct(public string $url, public ?array $location = null) {}

    public function via(object $notifiable): array
    {
        return ['database'];
    }
}

/**
 * One written before notices had a location.
 */
class PasswordChangedWithoutLocation extends BaseNotification
{
    public function __construct(public string $when, public ?string $ip = null) {}

    public function via(object $notifiable): array
    {
        return ['database'];
    }
}
