<?php

declare(strict_types=1);

/*
 * The contract app: Keyring in testbench's Laravel skeleton, with the
 * provider in app/Providers that sets it up and adds the test hooks.
 * server.php serves it and artisan runs its commands.
 *
 * It's set up here rather than in a testbench.yaml at the package root,
 * which `vendor/bin/testbench` would read: the analyser boots the package
 * through that file too, and would then analyse src/ against this app.
 */

use Inertia\ServiceProvider as InertiaServiceProvider;
use Keyring\KeyringServiceProvider;
use Orchestra\Testbench\Foundation\Application;
use Workbench\App\Providers\ContractServiceProvider;

use function Orchestra\Testbench\default_skeleton_path;

if (! defined('TESTBENCH_WORKING_PATH')) {
    define('TESTBENCH_WORKING_PATH', dirname(__DIR__));
}

require TESTBENCH_WORKING_PATH.'/vendor/autoload.php';

return Application::create(
    basePath: default_skeleton_path(),
    options: [
        'extra' => [
            'providers' => [
                // Keyring renders its pages through Inertia when it's
                // installed, as it is here.
                InertiaServiceProvider::class,
                KeyringServiceProvider::class,
                ContractServiceProvider::class,
            ],
            'dont-discover' => ['*'],
            // The rest comes from contract/bin/run-php: where the database
            // is, and the URL the app is served at.
            'env' => [
                'APP_ENV=local',
                'APP_KEY=base64:2fl+Ktvkfl+Fuz4Qp/A75G2RTiWVA/ZoKZvp6fiiM10=',
                'APP_DEBUG=false',
                'SESSION_DRIVER=database',
                'CACHE_STORE=database',
                'QUEUE_CONNECTION=sync',
                'MAIL_MAILER=array',
                'LOG_CHANNEL=stderr',
                'BCRYPT_ROUNDS=4',
            ],
        ],
    ],
);
