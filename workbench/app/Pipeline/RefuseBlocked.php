<?php

declare(strict_types=1);

namespace Workbench\App\Pipeline;

use Closure;
use Keyring\Enums\Purpose;
use Keyring\Pipeline\Context;

/**
 * Refuses to sign in anyone whose name starts with "Blocked", as a wrong
 * password is refused: a pipeline step of the app's own, which the Rust
 * contract app has too (rust/contract-app/src/policies.rs).
 */
final class RefuseBlocked
{
    public function handle(Context $context, Closure $next): Context
    {
        $name = (string) $context->attempt()->user()->getAttribute('name');

        if ($context->purpose === Purpose::Login && str_starts_with($name, 'Blocked')) {
            return $context->fail();
        }

        return $next($context);
    }
}
