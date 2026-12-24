<?php

declare(strict_types=1);

namespace Keyring\Notifications;

use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;
use Keyring\Support\MailText;

/**
 * Sent to the current address during an email change: your email is being
 * changed, with a link to cancel it. Unless the session that asked proved a
 * second factor the account has had a while, this address must confirm too,
 * and gets $confirmUrl. The notifiable is that bare
 * address, not your user.
 */
class EmailChangeNotice extends Notification
{
    /**
     * @param  string  $email  the new address, with most of its name hidden
     * @param  string|null  $contact  "support_contact" from config/keyring.php: a URL or an address
     */
    public function __construct(
        public string $email,
        #[\SensitiveParameter] public string $revertUrl,
        #[\SensitiveParameter] public ?string $confirmUrl = null,
        public ?string $contact = null,
    ) {}

    /**
     * @return list<string>
     */
    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    /**
     * The address is whatever was typed, so it goes through MailText::plain()
     * to stay plain text in a Markdown mail.
     */
    public function toMail(object $notifiable): MailMessage
    {
        $message = MailText::message($notifiable)
            ->subject(__('Your email address is being changed'))
            ->line(MailText::plain(__('Someone asked to change the email address on your account to :email.', ['email' => $this->email])));

        if ($this->confirmUrl !== null) {
            $message->line(__('To finish the change, confirm it from this address too.'))
                ->action(__('Confirm the change'), $this->confirmUrl);
        }

        $message
            ->line(__('Wasn\'t you? This link cancels the change and signs you out everywhere:'))
            ->line($this->revertUrl);

        return $this->contact === null
            ? $message
            : $message->line(MailText::contact(__('If this wasn\'t you and you need help, contact us:'), $this->contact));
    }
}
