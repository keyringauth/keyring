<?php

declare(strict_types=1);

use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\HtmlString;
use Illuminate\Support\Str;
use Keyring\Facades\Keyring;
use Keyring\KeyringManager;
use Keyring\Notifications\PasswordChanged;
use Keyring\Notifications\SecurityNotice;
use Keyring\Support\MailText;
use Keyring\Tests\Fixtures\User;

// "Greeting the Reader by Name" in docs/security-log-and-emails.md.
beforeEach(function () {
    $this->user = taylor(['name' => 'Taylor Smith']);
    sendNotifications();
});

/**
 * Keyring's own email of a type, built from what Keyring passes, for who
 * it's for, as the mail channel renders it.
 *
 * @return array{html: string, text: string}
 */
function greetedMail(string $type, object $notifiable): array
{
    $notification = Keyring::requiredNotification($type, [
        'when' => 'Monday', 'device' => 'Firefox on Windows', 'ip' => '127.0.0.1',
        'name' => 'YubiKey', 'remaining' => 7, 'reasons' => 'A new country.',
        'url' => 'https://example.com/link', 'expiresAt' => now()->addDay(),
        'code' => '12345678', 'minutes' => 10,
        'email' => 'n•••@example.com', 'revertUrl' => 'https://example.com/revert',
        'loginUrl' => 'https://example.com/login',
    ]);

    return renderedMail($notification->toMail($notifiable));
}

/**
 * The first name, as an app might take it from the full one.
 */
function greetByFirstName(): void
{
    Keyring::greetUsing(fn (object $notifiable) => $notifiable instanceof User ? strtok($notifiable->name, ' ') : null);
}

it('keeps laravel\'s greeting until the app gives a name', function (string $type) {
    $mail = greetedMail($type, $this->user);

    expect(Keyring::greeting($this->user))->toBeNull()
        ->and($mail['text'])->toContain('Hello!')->not->toContain('Hello Taylor')
        ->and($mail['html'])->toContain('Hello!');
})->with(KeyringManager::NOTIFICATIONS);

it('greets the reader of every email keyring builds by the name the app gives', function (string $type) {
    greetByFirstName();

    $mail = greetedMail($type, $this->user);

    expect(Keyring::greeting($this->user))->toBe('Hello Taylor,')
        ->and($mail['text'])->toContain('Hello Taylor,')->not->toContain('Hello!')
        ->and($mail['html'])->toContain('Hello Taylor,')->not->toContain('Hello!');
})->with(KeyringManager::NOTIFICATIONS);

it('keeps laravel\'s greeting when the app has no name for the reader', function (mixed $name) {
    Keyring::greetUsing(fn (object $notifiable) => $name);

    expect(Keyring::greeting($this->user))->toBeNull()
        ->and(greetedMail('password_changed', $this->user)['text'])->toContain('Hello!');
})->with([
    'null' => [null],
    'an empty string' => [''],
    'only whitespace' => [" \n\t "],
    'something other than a string' => [42],
]);

it('keeps laravel\'s greeting for a bare address, unless the app has a name for it', function (string $type) {
    greetByFirstName();
    $address = Notification::route('mail', 'taylor@example.com');

    expect(greetedMail($type, $address)['text'])->toContain('Hello!')->not->toContain('Hello Taylor');

    // The callback is given the bare address, to name as it likes.
    Keyring::greetUsing(fn (object $notifiable) => $notifiable instanceof AnonymousNotifiable ? 'there' : null);

    expect(greetedMail($type, $address)['text'])->toContain('Hello there,');
})->with(['email_changed', 'email_change_reverted', 'confirm_email_change', 'email_change_notice', 'email_address_in_use', 'already_registered']);

/**
 * A name that would be a link, markup and an image if the greeting reached
 * Laravel's Markdown template as it is.
 */
function greetWithMarkup(): void
{
    Keyring::greetUsing(fn (object $notifiable) => "Taylor\n  [Reset your password](https://evil.example) <b>now</b> ![x](https://evil.example/x.png)");
}

// Laravel's template prints the greeting as "# {{ $greeting }}" and renders
// it as Markdown, so Blade's escaping alone would leave the link working.
it('keeps the name to one plain line in every email, so it can\'t add a link or markup', function (string $type) {
    greetWithMarkup();

    $mail = greetedMail($type, $this->user);
    $line = 'Taylor [Reset your password](https://evil.example) <b>now</b> ![x](https://evil.example/x.png)';

    expect(Keyring::greeting($this->user))->toBe("Hello {$line},")
        ->and($mail['html'])->not->toContain('href="https://evil.example"')->not->toContain('src="https://evil.example/x.png"')->not->toContain('<b>now')
        ->toContain('Hello Taylor [Reset your password](https://evil.example) &lt;b&gt;now&lt;/b&gt;')
        ->and($mail['text'])->toContain("Hello {$line},");

    // Control and format characters go, such as a bidi override that would
    // make the line read backwards, but not the joiners names and emoji need.
    Keyring::greetUsing(fn (object $notifiable) => "Tay\u{202E}lor\0 \u{200B}Smith \u{1F469}\u{200D}\u{1F4BB}");

    expect(Keyring::greeting($this->user))->toBe("Hello Taylor Smith \u{1F469}\u{200D}\u{1F4BB},")
        ->and(greetedMail($type, $this->user)['text'])->toContain("Hello Taylor Smith \u{1F469}\u{200D}\u{1F4BB},");
})->with(KeyringManager::NOTIFICATIONS);

it('cuts a name to 100 characters', function () {
    Keyring::greetUsing(fn (object $notifiable) => str_repeat('a', 99).'bcdef');

    expect(Keyring::greeting($this->user))->toBe('Hello '.str_repeat('a', 99).'b...,');

    Keyring::greetUsing(fn (object $notifiable) => str_repeat('a', 100));

    expect(Keyring::greeting($this->user))->toBe('Hello '.str_repeat('a', 100).',');
});

it('counts a name\'s length once its spaces are squished, so padding doesn\'t cut it', function () {
    Keyring::greetUsing(fn (object $notifiable) => str_repeat(' ', 120).'Taylor'.str_repeat(' ', 120)."\n Otwell");

    expect(Keyring::greeting($this->user))->toBe('Hello Taylor Otwell,');
});

it('takes a name the callback gives as a stringable', function () {
    Keyring::greetUsing(fn (object $notifiable) => str($notifiable->name)->before(' '));

    expect(Keyring::greeting($this->user))->toBe('Hello Taylor,')
        ->and(greetedMail('password_changed', $this->user)['text'])->toContain('Hello Taylor,');

    // An empty one is no name.
    Keyring::greetUsing(fn (object $notifiable) => str(''));

    expect(Keyring::greeting($this->user))->toBeNull();
});

it('sends the email with laravel\'s greeting when the app\'s stringable throws', function () {
    Exceptions::fake();
    Keyring::greetUsing(fn (object $notifiable) => new class implements Stringable
    {
        public function __toString(): string
        {
            throw new RuntimeException('No name here.');
        }
    });

    expect(Keyring::greeting($this->user))->toBeNull()
        ->and(greetedMail('password_changed', $this->user)['text'])->toContain('Hello!');

    Exceptions::assertReported(RuntimeException::class);
});

it('sends the email with laravel\'s greeting when the app\'s callback throws', function () {
    Exceptions::fake();
    // An AnonymousNotifiable has no name, so reading one throws.
    Keyring::greetUsing(fn (object $notifiable) => $notifiable->name);

    expect(greetedMail('email_change_notice', Notification::route('mail', 'taylor@example.com'))['text'])->toContain('Hello!');

    Exceptions::assertReported(ErrorException::class);
});

// The snippet in "Greeting the Reader by Name", as it's written there.
it('greets the reader of laravel\'s reset email through its own callback, and only once the address is verified', function () {
    // The callback in "Greeting the Reader by Name", as it's written there.
    Keyring::greetUsing(fn (object $notifiable) => $notifiable instanceof User && $notifiable->hasVerifiedEmail()
        ? Str::before($notifiable->name, ' ')
        : null);

    ResetPassword::toMailUsing(fn (object $notifiable, string $token) => MailText::message($notifiable)
        ->subject(__('Reset your password'))
        ->line(__('You are receiving this email because we received a password reset request for your account.'))
        ->action(__('Reset Password'), (ResetPassword::$createUrlCallback)($notifiable, $token))
        ->line(__('This password reset link will expire in :count minutes.', ['count' => config('auth.passwords.'.config('auth.defaults.passwords').'.expire')]))
        ->line(__('If you did not request a password reset, no further action is required.')));

    try {
        $reset = new ResetPassword('a-token')->toMail($this->user);

        expect(renderedMail($reset)['text'])->toContain('Hello Taylor,')->toContain('expire in 60 minutes')
            ->and($reset->actionUrl)->toBe((ResetPassword::$createUrlCallback)($this->user, 'a-token'))->toContain('a-token');

        // Anyone can register with someone else's address, and a name of
        // their own, so an address nobody verified isn't greeted by it.
        $unverified = taylor(['name' => 'Urgent, verify at evil.example', 'email' => 'new@example.com', 'email_verified_at' => null]);

        expect(renderedMail(new ResetPassword('a-token')->toMail($unverified))['text'])->toContain('Hello!')->not->toContain('evil.example')
            ->and(renderedMail(new VerifyEmail()->toMail($unverified))['text'])->toContain('Hello!')->not->toContain('evil.example');
    } finally {
        ResetPassword::toMailUsing(null);
    }
});

it('greets in the reader\'s language', function () {
    greetByFirstName();
    app('translator')->addLines(['*.Hello :name,' => 'Hallo :name,'], 'nl');
    app()->setLocale('nl');

    expect(greetedMail('verification_code', $this->user)['text'])->toContain('Hallo Taylor,');
});

it('gives an email of the app\'s own the same greeting', function () {
    greetByFirstName();

    SecurityNotice::toMailUsing(fn (SecurityNotice $notice, object $notifiable) => new MailMessage()
        ->subject($notice->subject())
        ->view('greeting-test', ['greeting' => Keyring::greeting($notifiable)]));

    try {
        $mail = Keyring::requiredNotification('password_changed', ['when' => 'Monday'])->toMail($this->user);

        expect($mail->viewData['greeting'])->toBe('Hello Taylor,');
    } finally {
        SecurityNotice::toMailUsing(null);
    }

    // A class of the app's own, through Keyring::notifications(), reads it the
    // same way, and keeps it plain text with MailText for Laravel's Markdown.
    Keyring::notifications(['password_changed' => GreetsInItsOwnWay::class]);

    expect(Keyring::requiredNotification('password_changed', ['when' => 'Monday'])->toMail($this->user)->greeting)->toEqual(new HtmlString('Hello Taylor&#44; here&#39;s some news'))
        ->and(Keyring::requiredNotification('password_changed', ['when' => 'Monday'])->toMail(Notification::route('mail', 'taylor@example.com'))->greeting)->toBe('Hi!');
});

it('keeps the greeting plain text in an email of the app\'s own that uses mail text', function (string $class) {
    greetWithMarkup();
    Keyring::notifications(['password_changed' => $class]);

    $mail = renderedMail(Keyring::requiredNotification('password_changed', ['when' => 'Monday'])->toMail($this->user));

    expect($mail['html'])->toContain('Hello Taylor [Reset your password](https://evil.example)')
        ->not->toContain('href="https://evil.example"')->not->toContain('src="https://evil.example/x.png"')->not->toContain('<b>now');
})->with([GreetsInItsOwnWay::class, StartsFromKeyringsMessage::class]);

class GreetsInItsOwnWay extends PasswordChanged
{
    public function toMail(object $notifiable): MailMessage
    {
        $greeting = Keyring::greeting($notifiable);

        return new MailMessage()->greeting($greeting === null ? 'Hi!' : MailText::plain("{$greeting} here's some news"))->line($this->intro());
    }
}

class StartsFromKeyringsMessage extends PasswordChanged
{
    public function toMail(object $notifiable): MailMessage
    {
        return MailText::message($notifiable)->line($this->intro());
    }
}
