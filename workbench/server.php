<?php

declare(strict_types=1);

/*
 * The contract app's front controller, for PHP's built-in server:
 *
 *     KEYRING_CONTRACT_DATABASE=/tmp/contract.sqlite \
 *     KEYRING_CONTRACT_URL=http://localhost:8765 \
 *     php -S 127.0.0.1:8765 workbench/server.php
 *
 * (`contract/bin/run-php` does this.) `vendor/bin/testbench serve` would
 * leave a .env and a vendor link in testbench's Laravel skeleton once it's
 * stopped, and the PHP suite would then read that .env. This leaves those
 * alone; the only file it writes there is bootstrap/cache/services.php,
 * which `vendor/bin/testbench package:purge-skeleton` clears.
 *
 * It refuses requests that don't come from the machine itself, since the
 * test hooks make users and passkeys for anyone who can reach them.
 */

use Illuminate\Http\Request;

$app = require __DIR__.'/bootstrap.php';

$request = Request::capture();

if (! in_array($request->server->get('REMOTE_ADDR'), ['127.0.0.1', '::1'], true)) {
    http_response_code(403);
    header('Content-Type: application/json');
    echo '{"message":"The contract app only answers requests from this machine."}';

    return;
}

$app->handleRequest($request);
