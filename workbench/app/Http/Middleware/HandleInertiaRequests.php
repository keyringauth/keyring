<?php

declare(strict_types=1);

namespace Workbench\App\Http\Middleware;

use Inertia\Middleware;

/**
 * Inertia's middleware with nothing shared but the errors a form flashed,
 * as the Rust contract app has it, so an Inertia visit gets Keyring's pages
 * as page objects the suite can compare.
 */
class HandleInertiaRequests extends Middleware
{
    //
}
