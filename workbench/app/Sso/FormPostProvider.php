<?php

declare(strict_types=1);

namespace Workbench\App\Sso;

use Keyring\Sso\Providers\OidcProvider;

/**
 * The fake identity provider the contract suite serves, asked to post the
 * user back (response_mode=form_post), as Apple does: the contract app's
 * "contract-post" provider, which pins how Keyring takes a posted callback.
 */
class FormPostProvider extends OidcProvider
{
    public function postsBack(): bool
    {
        return true;
    }
}
