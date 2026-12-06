<?php

declare(strict_types=1);

namespace Keyring\Notifications;

class PasswordRemoved extends SecurityNotice
{
    public function subject(): string
    {
        return __('Your password was removed');
    }

    public function intro(): string
    {
        return __('The password for your account was just removed. You now sign in another way, such as with a passkey.');
    }

    /**
     * Not a password to change: there's none now.
     */
    public function ifNotYou(): string
    {
        return __('If this wasn\'t you, someone else may be signed in to your account. Sign out of your account everywhere and remove any sign-in method you don\'t recognise straight away.');
    }
}
