<?php

declare(strict_types=1);

namespace Keyring\Tests;

use App\Actions\Keyring\CreateNewUser;
use App\Actions\Keyring\ResetUserPassword;
use App\Actions\Keyring\UpdateUserPassword;
use App\Actions\Keyring\ValidateEmailChange;
use Carbon\CarbonImmutable;
use ErrorException;
use Illuminate\Auth\Events\Registered;
use Illuminate\Auth\Listeners\SendEmailVerificationNotification;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Features;
use Keyring\KeyringServiceProvider;
use Keyring\Sso\HostResolver;
use Keyring\Testing\InteractsWithKeyring;
use Keyring\Tests\Fixtures\User;
use Orchestra\Testbench\TestCase as Orchestra;

use function Orchestra\Testbench\load_migration_paths;

abstract class TestCase extends Orchestra
{
    use InteractsWithKeyring, RefreshDatabase;

    protected function getPackageProviders($app): array
    {
        return [
            KeyringServiceProvider::class,
        ];
    }

    protected function defineEnvironment($app): void
    {
        // Like Laravel's starter kits, so nothing relies on mutable dates.
        Date::use(CarbonImmutable::class);

        $app['config']->set('database.default', getenv('DB_CONNECTION') ?: 'testing');
        $app['config']->set('auth.providers.users.model', User::class);

        // Every feature, so the suite covers them all. Tests of a feature
        // being off turn it off themselves.
        $app['config']->set('keyring.features', Features::all());
        // What a new Laravel app uses, so nothing relies on PHP serialization.
        $app['config']->set('session.serialization', 'json');

        // Migrated once per process, with each test in a transaction. Loaded
        // through testbench's defineDatabaseMigrations() instead, the tables
        // are dropped and made again around every other test. A test that
        // changes the schema on MySQL commits it, and Laravel then migrates
        // afresh for the next one.
        load_migration_paths($app, [__DIR__.'/database/migrations', __DIR__.'/../database/migrations']);
    }

    protected function setUp(): void
    {
        parent::setUp();

        // While testing, Laravel drops deprecations without a word. Thrown,
        // they fail the test that hit one, so a removal can't arrive unseen.
        // Not on the oldest versions allowed, which raise ones only a newer
        // release of theirs takes away. One Laravel itself causes in
        // Symfony is let through: see withoutDeprecationHandling() below.
        if (! getenv('KEYRING_TEST_LOWEST')) {
            $this->withoutDeprecationHandling();
        }

        // No test asks the network's DNS about a provider's hosts.
        HostResolver::fake();

        // A full install: the usual sign-in methods, and the actions
        // registered like the published provider does.
        Keyring::factors([Password::class, WebAuthn::passkeys(), Totp::class, RecoveryCodes::class]);
        Keyring::createUsersUsing(CreateNewUser::class)
            ->resetUserPasswordsUsing(ResetUserPassword::class)
            ->updateUserPasswordsUsing(UpdateUserPassword::class)
            ->validateEmailChangesUsing(ValidateEmailChange::class);

        // Laravel's own listener for new users, which an app's event service
        // provider registers and testbench leaves out.
        Event::listen(Registered::class, SendEmailVerificationNotification::class);
    }

    /**
     * Throw deprecations, like Laravel's own version, except one.
     *
     * Symfony 8.1 deprecated setting a response's header bag directly, and
     * Laravel 13.44.1's Response constructor still does it on Symfony 8.2,
     * so every response raises a deprecation Keyring can't fix. Only that
     * one is let through: raised in symfony/http-foundation, with a message
     * about directly setting the "headers" property, by a call whose first
     * caller outside Symfony is in laravel/framework. Everything else
     * throws, including this same deprecation when Keyring or a test sets
     * the property. Remove this override once Laravel stops setting the
     * property; DeprecationHandlingTest fails when that happens.
     *
     * @return $this
     */
    protected function withoutDeprecationHandling(): static
    {
        if ($this->originalDeprecationHandler == null) {
            $this->originalDeprecationHandler = set_error_handler(function (int $level, string $message, string $file = '', int $line = 0): bool {
                if ($level === E_USER_DEPRECATED && $this->isLaravelsHeadersDeprecation($message, debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS))) {
                    return true;
                }

                if (in_array($level, [E_DEPRECATED, E_USER_DEPRECATED]) || (error_reporting() & $level)) {
                    throw new ErrorException($message, 0, $level, $file, $line);
                }

                return true;
            });
        }

        return $this;
    }

    /**
     * Whether this is the headers deprecation Symfony raises for the way
     * Laravel's Response constructor sets the property.
     *
     * @param  list<array{file?: string}>  $trace
     */
    private function isLaravelsHeadersDeprecation(string $message, array $trace): bool
    {
        if (! str_contains($message, 'Directly setting property "headers"')) {
            return false;
        }

        $sep = DIRECTORY_SEPARATOR;
        $vendor = realpath(__DIR__.'/../vendor').$sep;
        $symfony = $vendor.'symfony'.$sep;
        $httpFoundation = $symfony.'http-foundation'.$sep;
        $laravel = $vendor.'laravel'.$sep.'framework'.$sep;

        $files = array_values(array_filter(
            array_column($trace, 'file'),
            // Symfony's trigger_deprecation(), which only passes it on.
            fn (string $file): bool => ! str_starts_with($file, $symfony.'deprecation-contracts'.$sep),
        ));

        if (! isset($files[0]) || ! str_starts_with($files[0], $httpFoundation)) {
            return false;
        }

        // The first code outside Symfony, which used the deprecated part.
        foreach ($files as $file) {
            if (! str_starts_with($file, $symfony)) {
                return str_starts_with($file, $laravel);
            }
        }

        return false;
    }

    /**
     * Send these cookies and none of the ones set for earlier requests.
     *
     * @param  array<string, string>  $cookies
     */
    public function withOnlyCookies(array $cookies): static
    {
        $this->defaultCookies = [];

        return $this->withCookies($cookies);
    }

    /**
     * Make requests the way an Inertia page visit would, so pages come back as JSON.
     */
    protected function inertia(): static
    {
        return $this->withHeaders(['X-Inertia' => 'true']);
    }
}
