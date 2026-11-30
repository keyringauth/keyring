<?php

declare(strict_types=1);

/*
 * The contract app's front controller, for PHP's built-in server:
 *
 *     php -S 127.0.0.1:8765 workbench/server.php
 *
 * `vendor/bin/testbench serve` would leave a .env and a vendor link in
 * testbench's Laravel skeleton once it's stopped, and the PHP suite would
 * then read that .env. This changes nothing outside the request.
 */

use Illuminate\Http\Request;

$app = require __DIR__.'/bootstrap.php';

$app->handleRequest(Request::capture());
