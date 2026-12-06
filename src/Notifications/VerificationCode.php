<?php

declare(strict_types=1);

namespace Keyring\Notifications;

use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;
use Keyring\Support\MailText;

/**
 * The code for signing in with an email code, or for adding one as a sign-in
 * method ($enrolling). Not queued, so it arrives while the user waits.
 * $contact is "support_contact" from config/keyring.php: a URL or an address.
 * $url is the sign-in link, when the factor sends one (EmailCode::withLink()):
 * a button that signs in from the browser that started, and anywhere else
 * opens a page asking for the code to be typed in the browser that started.
 * $signingIn is true for a code that signs in on its own
 * (EmailCode::asSignIn()), which anyone can ask for with the address: one
 * nobody asked for says nothing about the password. $withoutPassword is
 * true for a user who has none to change, who is told to sign out their
 * other sessions instead.
 *
 * The code is in a line of its own text, as one run of digits beside the
 * word "code", in the HTML and the plain-text part alike. That's what mail
 * apps look for when they offer to copy a code or fill it in. Nothing
 * promises they will: it's their guess, not a standard. It isn't in the
 * subject, which mail providers and apps keep in their logs.
 */
class VerificationCode extends Notification
{
    public function __construct(
        #[\SensitiveParameter] public string $code,
        public int $minutes,
        public bool $enrolling = false,
        public ?string $contact = null,
        #[\SensitiveParameter] public ?string $url = null,
        public bool $signingIn = false,
        public bool $withoutPassword = false,
    ) {}

    /**
     * @return list<string>
     */
    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        $message = MailText::message($notifiable)
            ->subject(__('Your verification code'))
            ->line(__('Your verification code is :code', ['code' => $this->code]))
            ->line(__('It expires in :minutes minutes.', ['minutes' => $this->minutes]));

        if ($this->url !== null) {
            $message->action(__('Sign in'), $this->url)
                ->line(__('The button only works in the browser where you started signing in. Anywhere else, type the code in that browser instead.'));
        }

        $message->line(match (true) {
            $this->signingIn => __('If you didn\'t try to sign in, you can ignore this email. Nobody can sign in without this code.'),
            $this->withoutPassword => __('If you didn\'t ask for this code, someone may be signed in to your account. Please sign out of your other sessions and check your sign-in methods.'),
            $this->enrolling => __('If you didn\'t ask to add this email as a sign-in method, someone may be signed in to your account. Please change your password.'),
            default => __('If you didn\'t try to sign in, someone may know your password. Please change it.'),
        });

        return $this->contact === null
            ? $message
            : $message->line(MailText::contact(__('If this wasn\'t you and you need help, contact us:'), $this->contact));
    }
}
