<?php

declare(strict_types=1);

namespace Workbench\App\Providers;

use App\Actions\Keyring\CreateNewUser;
use App\Actions\Keyring\ResetUserPassword;
use App\Actions\Keyring\UpdateUserPassword;
use App\Actions\Keyring\ValidateEmailChange;
use Carbon\CarbonImmutable;
use Illuminate\Auth\Events\Registered;
use Illuminate\Auth\Listeners\SendEmailVerificationNotification;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Features;
use RuntimeException;
use Workbench\App\Http\Controllers\TestHooksController;
use Workbench\App\Http\Middleware\MoveClock;
use Workbench\App\Models\User;

use function Orchestra\Testbench\default_migration_path;

/**
 * The PHP contract app: Keyring set up as tests/TestCase.php sets it up,
 * served over HTTP for the suite in contract/ (see workbench/bootstrap.php),
 * plus the test hooks under /_keyring-test that suite uses. Nothing in src/
 * knows about the hooks.
 */
class ContractServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // Like Laravel's starter kits, so nothing relies on mutable dates.
        Date::use(CarbonImmutable::class);

        // The stub actions create App\Models\User, which this app calls its own.
        if (! class_exists(\App\Models\User::class)) {
            class_alias(User::class, \App\Models\User::class);
        }

        config([
            'auth.providers.users.model' => User::class,
            // Every feature, as the PHP suite has them.
            'keyring.features' => Features::all(),
            // What a new Laravel app uses, so nothing relies on PHP serialization.
            'session.serialization' => 'json',
            // Never sweep sessions: a request on a moved clock would see
            // other browsers' sessions as long idle and delete them.
            'session.lottery' => [0, 100],
            // Every request comes from 127.0.0.1, so the limit on one address
            // would otherwise be reached by the suite as a whole. The limits
            // on one account still apply.
            'keyring.limits.per_ip' => 10000,
        ]);

        // Where this run keeps its data and is served, which contract/bin/run-php
        // sets. Read from the process itself: under PHP's built-in server,
        // env() only sees what testbench loaded, not what the process inherited.
        $database = getenv('KEYRING_CONTRACT_DATABASE');

        if (! is_string($database) || $database === '') {
            throw new RuntimeException('Set KEYRING_CONTRACT_DATABASE to the SQLite file the contract app keeps its data in, or run contract/bin/run-php.');
        }

        config(['database.default' => 'sqlite', 'database.connections.sqlite.database' => $database]);

        if (is_string($url = getenv('KEYRING_CONTRACT_URL'))) {
            config(['app.url' => $url]);
        }
    }

    public function boot(): void
    {
        // A full install: the usual sign-in methods, and the actions
        // registered like the published provider does.
        Keyring::factors([Password::class, WebAuthn::passkeys(), Totp::class, RecoveryCodes::class]);
        Keyring::createUsersUsing(CreateNewUser::class)
            ->resetUserPasswordsUsing(ResetUserPassword::class)
            ->updateUserPasswordsUsing(UpdateUserPassword::class)
            ->validateEmailChangesUsing(ValidateEmailChange::class);

        Event::listen(Registered::class, SendEmailVerificationNotification::class);

        // Keyring's tables, and the users, cache and jobs tables of a new
        // Laravel app, which testbench's skeleton keeps.
        $this->loadMigrationsFrom([dirname(__DIR__, 3).'/database/migrations', default_migration_path()]);

        $this->app->make(Kernel::class)->prependMiddleware(MoveClock::class);

        // Outside the web group: no session, cookies or CSRF token, so a hook
        // changes nothing about the browser a test is simulating.
        Route::prefix('_keyring-test')->group(function () {
            Route::post('/users', [TestHooksController::class, 'user']);
            Route::post('/totp', [TestHooksController::class, 'totp']);
            Route::post('/recovery-codes', [TestHooksController::class, 'recoveryCodes']);
            Route::post('/passkeys', [TestHooksController::class, 'passkey']);
            Route::post('/security-log', [TestHooksController::class, 'securityLog']);
        });
    }
}
