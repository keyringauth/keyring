<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Carbon\Exceptions\InvalidTimeZoneException;
use Illuminate\Contracts\Translation\HasLocalePreference;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Notification;
use Keyring\Events\PasswordChanged as PasswordChangedEvent;
use Keyring\Notifications\NewDevice;
use Keyring\Notifications\PasswordChanged;
use Keyring\Notifications\SecurityNotice;
use Keyring\Tests\Fixtures\User;

// A security email's "When" line is the moment in the reader's language and
// in the app's timezone when the notice was made, or one the app picks per
// person.
beforeEach(function () {
    $this->user = taylor();
    $this->at = CarbonImmutable::parse('2026-12-03 19:41:00', 'UTC');
    $this->makeNotice = fn () => new PasswordChanged(when: $this->at->toDayDateTimeString(), at: $this->at);
    $this->notice = ($this->makeNotice)();
});

afterEach(function () {
    SecurityNotice::timezoneUsing(null);
});

it('shows the time as it always did for an English app in UTC', function () {
    expect($this->notice->whenFor($this->user))->toBe('Thu, Dec 3, 2026 7:41 PM')->toBe($this->notice->when)
        ->and(renderedMail($this->notice->toMail($this->user))['text'])->toContain('When: Thu, Dec 3, 2026 7:41 PM');
});

it('shows the time in the app\'s language and timezone', function (string $locale, string $timezone, string $shown) {
    app()->setLocale($locale);
    config(['app.timezone' => $timezone]);

    expect(renderedMail(($this->makeNotice)()->toMail($this->user))['text'])->toContain("When: {$shown}");
})->with([
    'Dutch in Amsterdam' => ['nl', 'Europe/Amsterdam', 'do. 3 dec. 2026 20:41'],
    'German in Berlin' => ['de', 'Europe/Berlin', 'Do., 3. Dez 2026 20:41'],
    'English in New York' => ['en', 'America/New_York', 'Thu, Dec 3, 2026 2:41 PM'],
    // Carbon has no formats for it, so English stands in for an empty line.
    'a locale Carbon doesn\'t know' => ['xx', 'UTC', 'Thu, Dec 3, 2026 7:41 PM'],
]);

it('takes the format from the translation, for each language its own', function () {
    app('translator')->addLines(['keyring.notice_time' => 'D MMMM YYYY [om] HH:mm'], 'nl', 'keyring');
    app()->setLocale('nl');
    config(['app.timezone' => 'Europe/Amsterdam']);
    $this->notice = ($this->makeNotice)();

    expect($this->notice->whenFor($this->user))->toBe('3 december 2026 om 20:41');

    // English keeps Keyring's.
    app()->setLocale('en');

    expect($this->notice->whenFor($this->user))->toBe('Thu, Dec 3, 2026 8:41 PM');
});

it('keeps Keyring\'s format for a language with no line of its own, whatever the fallback', function () {
    // A published Dutch file from before notice_time, with Dutch as the
    // fallback too, so the translator gives back the key.
    app('translator')->addLines(['keyring.invalid' => 'Dat werkte niet.'], 'nl', 'keyring');
    app('translator')->setFallback('nl');
    app()->setLocale('nl');

    expect(__('keyring::keyring.notice_time'))->toBe('keyring::keyring.notice_time')
        ->and($this->notice->whenFor($this->user))->toBe('do. 3 dec. 2026 19:41');
});

it('shows it in the language the user prefers, as Laravel sends it', function () {
    config(['mail.default' => 'array']);
    $dutch = new class(['email' => 'anna@example.com']) extends User implements HasLocalePreference
    {
        public function preferredLocale(): string
        {
            return 'nl';
        }
    };

    Notification::sendNow($dutch, $this->notice);

    expect(Mail::mailer('array')->getSymfonyTransport()->messages()->sole()->getOriginalMessage()->getTextBody())->toContain('When: do. 3 dec. 2026 19:41')
        ->and(app()->getLocale())->toBe('en');
});

it('shows it in the timezone the app gives for each person, and the app\'s for the rest', function () {
    config(['app.timezone' => 'Europe/Amsterdam']);
    $this->notice = ($this->makeNotice)();
    SecurityNotice::timezoneUsing(fn (object $notifiable) => $notifiable instanceof User ? 'America/New_York' : null);

    expect($this->notice->whenFor($this->user))->toBe('Thu, Dec 3, 2026 2:41 PM')
        // A copy to a bare address.
        ->and($this->notice->whenFor(Notification::route('mail', 'old@example.com')))->toBe('Thu, Dec 3, 2026 8:41 PM');

    // Gone again, the app's for everyone.
    SecurityNotice::timezoneUsing(null);

    expect($this->notice->whenFor($this->user))->toBe('Thu, Dec 3, 2026 8:41 PM');
});

it('keeps the timezone the request had on the queue, where the worker has another', function () {
    // The request set the user's timezone; the worker runs with the app's default.
    config(['app.timezone' => 'Europe/Amsterdam']);
    $queued = unserialize(serialize(($this->makeNotice)()));
    config(['app.timezone' => 'UTC']);

    expect($queued->whenFor($this->user))->toBe('Thu, Dec 3, 2026 8:41 PM');

    // What the app gives for the person, read on the queue, still comes first.
    SecurityNotice::timezoneUsing(fn () => 'America/New_York');

    expect($queued->whenFor($this->user))->toBe('Thu, Dec 3, 2026 2:41 PM');
});

it('uses the worker\'s timezone for a notice queued before it kept one', function () {
    config(['app.timezone' => 'Europe/Amsterdam']);
    $old = new ReflectionClass(PasswordChanged::class)->newInstanceWithoutConstructor();
    $old->when = $this->at->toDayDateTimeString();
    $old->at = $this->at;

    expect($old->whenFor($this->user))->toBe('Thu, Dec 3, 2026 8:41 PM');
});

it('reports a timezone that isn\'t one, and still sends the email with the app\'s', function () {
    Exceptions::fake();
    SecurityNotice::timezoneUsing(fn () => 'Mars/Olympus_Mons');

    expect(renderedMail($this->notice->toMail($this->user))['text'])->toContain('When: Thu, Dec 3, 2026 7:41 PM');
    Exceptions::assertReported(fn (InvalidTimeZoneException $e) => str_contains($e->getMessage(), 'Mars/Olympus_Mons'));
});

it('shows the text it was given when it has no moment', function () {
    expect(new NewDevice(when: 'Monday')->whenFor(new AnonymousNotifiable))->toBe('Monday');
});

it('shows the moment of the event in the emails Keyring sends', function () {
    Notification::fake();
    sendNotifications(['password_changed']);
    $this->travelTo($this->at);
    app()->setLocale('nl');
    config(['app.timezone' => 'Europe/Amsterdam']);

    event(new PasswordChangedEvent($this->user));

    $notice = Notification::sent($this->user, PasswordChanged::class)->sole();

    expect($notice->at->getTimestamp())->toBe($this->at->getTimestamp())
        ->and(renderedMail($notice->toMail($this->user))['text'])->toContain('When: do. 3 dec. 2026 20:41');
});
