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
use Keyring\Support\MailText;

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

        $message = MailText::message($notifiable)->subject($this->subject())->line(MailText::plain($this->intro()));

        $details = array_filter([__('When') => $this->when, __('Device') => $this->device, __('IP address') => $this->ip]);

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
