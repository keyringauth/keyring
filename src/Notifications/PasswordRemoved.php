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
}
