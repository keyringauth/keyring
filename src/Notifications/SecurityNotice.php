<?php

declare(strict_types=1);

namespace Keyring\Notifications;

use Closure;
use DateTimeInterface;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Mail\Mailable;
use Illuminate\Contracts\Queue\ShouldQueueAfterCommit;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;
use Illuminate\Support\Facades\Lang;
use Keyring\Support\CountryNames;
use Keyring\Support\MailText;
use Locale;

/**
 * What every security notice shares. To send one somewhere else or from
 * your own views, extend it and give Keyring::notifications() your class.
 * To write the email of every notice yourself, use toMailUsing().
 *
 * Queued once any open transaction commits, so a change that's rolled back
 * is never announced.
 */
abstract class SecurityNotice extends Notification implements ShouldQueueAfterCommit
{
    use Queueable;

    /**
     * The app's own email for every notice, when it has one.
     *
     * @var (Closure(self, object): (MailMessage|Mailable))|null
     */
    protected static ?Closure $toMailCallback = null;

    /**
     * Keyring fills in whichever of these the notice has. Some hold what
     * users and browsers sent (a key's name, a user agent), cut to one line,
     * so escape them for wherever you show them. $when is $at as text in
     * the app's timezone: format $at yourself for the user's own. $contact
     * is "support_contact" from config/keyring.php: a URL or an address.
     * $location is where the locator placed the request, when it could:
     * its city, region and country, whichever it knew. place() says it in
     * words.
     *
     * @param  array<string, mixed>|null  $location
     */
    public function __construct(
        public string $when,
        public ?DateTimeInterface $at = null,
        public ?string $device = null,
        public ?string $ip = null,
        public ?string $name = null,
        public ?int $remaining = null,
        public ?string $reasons = null,
        public ?string $url = null,
        public ?string $contact = null,
        public ?array $location = null,
    ) {}

    /**
     * Write the email of every notice yourself, from your own views say.
     * The callback is given the notice and who it's for, and returns the
     * mail. Null goes back to Keyring's own.
     *
     * @param  (Closure(self, object): (MailMessage|Mailable))|null  $callback
     */
    public static function toMailUsing(?Closure $callback): void
    {
        self::$toMailCallback = $callback;
    }

    /**
     * Where the request came from, as the email says it: "near Leeds,
     * United Kingdom", or "United Kingdom" when the country is all the
     * locator knew, or null. An IP address only places someone roughly, so a
     * town is "near". A country code is named in the app's language: in
     * English from Keyring's own table, and in another with ext-intl.
     */
    public function place(): ?string
    {
        $text = fn (string $field) => is_string($value = $this->location[$field] ?? null) && trim($value) !== '' ? trim($value) : null;

        $town = $text('city') ?? $text('region');
        $country = ($country = $text('country')) === null ? null : $this->countryName($country);

        if ($town === null) {
            return $country;
        }

        return $country === null
            ? $this->keyringLine('keyring::keyring.near', ['place' => $town])
            : $this->keyringLine('keyring::keyring.near_in', ['place' => $town, 'country' => $country]);
    }

    /**
     * A line of Keyring's own translations. Keyring ships English alone, so
     * an app in another language, with a fallback that isn't English, would
     * get the key back for a line its copy leaves out: Keyring's English
     * stands in. Lang::has() decides, rather than comparing the line to its
     * key, which a handleMissingKeysUsing() callback may have changed.
     *
     * @param  array<string, string>  $replace
     */
    protected function keyringLine(string $key, array $replace): string
    {
        return __($key, $replace, Lang::has($key) ? null : 'en');
    }

    /**
     * A two-letter country code's name in the app's language ("GB" is
     * "United Kingdom"). English comes from Keyring's own table, the one
     * the Rust crate and the Go module name countries with, so every port
     * and every host's ICU says the same. Another language needs ext-intl,
     * and without it gets the English name. A code neither knows, and
     * anything that isn't a code, is shown as the locator gave it.
     */
    protected function countryName(string $country): string
    {
        if (preg_match('/^[A-Za-z]{2}$/', $country) !== 1) {
            return $country;
        }

        $locale = app()->getLocale();

        return extension_loaded('intl') && preg_match('/^en($|[_-])/i', $locale) !== 1
            ? (Locale::getDisplayRegion('-'.$country, $locale) ?: $country)
            : CountryNames::ENGLISH[strtoupper($country)] ?? $country;
    }

    abstract public function subject(): string;

    abstract public function intro(): string;

    /**
     * The label of the button to $url, for notices that have one.
     */
    public function action(): ?string
    {
        return null;
    }

    /**
     * What to do if it wasn't the user, the email's last word before who to
     * contact.
     */
    public function ifNotYou(): string
    {
        return __('If this wasn\'t you, change your password and check your sign-in methods straight away.');
    }

    /**
     * The notifiable is a bare address, not your user, for the copies of an
     * email change sent to the address the account no longer has.
     *
     * @return list<string>
     */
    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    /**
     * Mail lines are read as Markdown, so anything that could hold a user's
     * text goes through MailText::plain() to stay plain text.
     */
    public function toMail(object $notifiable): MailMessage|Mailable
    {
        if (self::$toMailCallback !== null) {
            return (self::$toMailCallback)($this, $notifiable);
        }

        $message = new MailMessage()->subject($this->subject())->line(MailText::plain($this->intro()));

        $details = array_filter([__('When') => $this->when, __('Device') => $this->device, __('Location') => $this->place(), __('IP address') => $this->ip]);

        foreach ($details as $label => $value) {
            $message->line(MailText::plain("{$label}: {$value}"));
        }

        if ($this->url !== null && $this->action() !== null) {
            $message->action($this->action(), $this->url);
        }

        $message->line($this->ifNotYou());

        return $this->contact === null
            ? $message
            : $message->line(MailText::contact(__('If this wasn\'t you and you need help, contact us:'), $this->contact));
    }
}
