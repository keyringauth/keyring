<?php

declare(strict_types=1);

namespace Keyring\Events;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Queue\SerializesModels;

/**
 * A "remember me" cookie signed in a browser the account hasn't used, while
 * the account was at "devices.limit". The cookie proved nothing, so it
 * can't make room by forgetting another device, and no device is recorded:
 * the session is on none. Keyring logs it as "new_device" and sends the
 * "new_device" email, without a "this wasn't me" link, as there is no
 * device for one to sign out.
 */
class UnrecordedDeviceSignedIn
{
    use Dispatchable, SerializesModels;

    /**
     * @param  string  $handle  the session's handle, as the sessions list shows it
     * @param  ?string  $device  a readable name for the browser, such as "Firefox on Windows"
     */
    public function __construct(
        public readonly Authenticatable $user,
        public readonly string $handle,
        public readonly ?string $device,
    ) {}
}
