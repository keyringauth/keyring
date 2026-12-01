<?php

declare(strict_types=1);

namespace Keyring\Support;

use Keyring\Contracts\Factor;
use Keyring\Enums\Category;
use Keyring\Factors\EmailCode;
use Keyring\Models\Authenticator;

/**
 * Steps at sign in that aren't factors (Category::Address), and which of
 * them go where whoever added them said.
 *
 * @internal
 */
final class AddressStep
{
    /**
     * Whether it's a step to an address of its own, rather than to the
     * account's own address as an emailed code is: a code by text message
     * to a number given as it was added, say. Whoever adds one chooses
     * where its proof goes, so it's guarded as a factor is, though it never
     * counts as one: adding it takes the password where adding a factor
     * would (AuthenticatorChanges::needsPassword()), and it isn't asked for
     * until it's established (UserKeyring::isEstablished()). Otherwise a
     * copy of a session could add one sent to itself, and every sign in
     * after would need it, which a password reset wouldn't undo.
     *
     * Any address step but Keyring's own EmailCode is taken to be one,
     * whether or not it asks for an address of its own: Keyring can't tell
     * where a factor sends its codes. A subclass of EmailCode is one too,
     * since it may send them somewhere else.
     */
    public static function bringsItsOwnAddress(Factor $factor, Authenticator $authenticator): bool
    {
        return $factor::class !== EmailCode::class
            && in_array(Category::Address, $factor->categories($authenticator), true);
    }
}
