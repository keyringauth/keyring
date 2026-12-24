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
use Illuminate\Cache\RateLimiter;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Http\Request;
use Illuminate\Mail\Events\MessageSent;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Str;
use Keyring\Contracts\Signal;
use Keyring\Devices\HeaderLocator;
use Keyring\Devices\UserAgent;
use Keyring\Facades\Keyring;
use Keyring\Factors\EmailCode;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\SingleSignOn;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;
use Keyring\Features;
use Keyring\Login\Attempt;
use Keyring\Login\Requirement;
use Keyring\Pipeline\Steps;
use Keyring\Pipeline\Steps\ResolveDevice;
use Keyring\Risk\Signals;
use Keyring\Support\TooManyAttempts;
use RuntimeException;
use Symfony\Component\Mime\Address;
use Workbench\App\Actions\CreateUserWithoutPassword;
use Workbench\App\Factors\Partner;
use Workbench\App\Factors\TextMessage;
use Workbench\App\Http\Controllers\SignUpController;
use Workbench\App\Http\Controllers\TestHooksController;
use Workbench\App\Http\Middleware\HandleInertiaRequests;
use Workbench\App\Http\Middleware\MoveClock;
use Workbench\App\Http\Middleware\OtherProvider;
use Workbench\App\Models\User;
use Workbench\App\Pipeline\RefuseBlocked;
use Workbench\App\Risk\OnlyWhenAsked;
use Workbench\App\Sso\FormPostProvider;

use function Orchestra\Testbench\default_migration_path;

/**
 * The PHP contract app: Keyring set up as tests/TestCase.php sets it up,
 * served over HTTP for the suite in contract/ (see workbench/bootstrap.php),
 * plus the test hooks under /_keyring-test that suite uses. Nothing in src/
 * knows about the hooks.
 */
class ContractServiceProvider extends ServiceProvider
{
    /**
     * The risk signals a request can ask for, by the name it asks with:
     * every one that runs without the network.
     *
     * @var array<string, class-string<Signal>>
     */
    private const array SIGNALS = [
        'new_device' => Signals\NewDevice::class,
        'new_country' => Signals\NewCountry::class,
        'impossible_travel' => Signals\ImpossibleTravel::class,
        'repeated_factor_failures' => Signals\RepeatedFactorFailures::class,
        'success_after_failures' => Signals\SuccessAfterFailures::class,
        'credential_stuffing' => Signals\CredentialStuffing::class,
        'inactive_account' => Signals\InactiveAccount::class,
        'recently_changed_recovery' => Signals\RecentlyChangedRecovery::class,
        'session_fingerprint_changed' => Signals\SessionFingerprintChanged::class,
    ];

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
            // Where a held user changes their password: a frontend's own
            // page, which the 403 names as it's set.
            'keyring.password_change_url' => '/settings/password',
            // Pages that also serve guests (the welcome and docs pages below).
            'keyring.sessions.continue_as_guest' => ['contract.welcome', 'contract.docs.*'],
            // Where keyring.enrolled sends a user who still has to add a
            // second factor: a frontend's own page, as the installer sets it.
            'keyring.enrollment_url' => '/settings/security',
            // Locations from Cloudflare's headers, which only the risk tests
            // send.
            'keyring.devices.locator' => HeaderLocator::class,
            // Every signature a passkey may use, the post-quantum ML-DSA
            // levels after the usual two, so the suite can add and sign in
            // with keys of each.
            'keyring.webauthn.algorithms' => ['ES256', 'EdDSA', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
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

        // The fake identity provider the suite serves (contract/src/idp.ts),
        // as an OpenID Connect provider named "contract", again as
        // "contract-post", which posts the user back, and its stand-in for
        // Apple as "contract-apple".
        if (is_string($idp = getenv('KEYRING_CONTRACT_IDP')) && $idp !== '') {
            config(['keyring.sso.providers' => [
                'contract' => [
                    'driver' => 'oidc',
                    'name' => 'Contract',
                    'issuer' => $idp,
                    'client_id' => 'keyring-contract',
                    'client_secret' => 'contract-secret',
                ],
                // The same provider, posting the user back, as Apple does.
                'contract-post' => [
                    'driver' => 'contract-form-post',
                    'name' => 'Contract (post)',
                    'issuer' => $idp,
                    'client_id' => 'keyring-contract',
                    'client_secret' => 'contract-secret',
                ],
            ]]);

            // Its stand-in for Apple, with Keyring's own driver, signing
            // its client secrets with the key bin/run-php made.
            if (is_string($key = getenv('KEYRING_CONTRACT_APPLE_KEY')) && $key !== '') {
                config(['keyring.sso.providers.contract-apple' => [
                    'driver' => 'apple',
                    'issuer' => $idp.'/apple',
                    'client_id' => 'com.keyring.contract.web',
                    'team_id' => 'CONTRACT01',
                    'key_id' => 'CONTRACTK1',
                    'private_key' => $key,
                    'notification_audiences' => ['com.keyring.contract'],
                ]]);
            }
        }
    }

    public function boot(): void
    {
        // The suite is the app's trusted proxy: it sends Cloudflare's
        // location headers with X-Forwarded-For, as Cloudflare would, and
        // the locator only believes them from a trusted proxy.
        TrustProxies::at(['127.0.0.1', '::1']);

        // A full install: the usual sign-in methods, and the actions
        // registered like the published provider does. Plus `text`, a step
        // sent to an address of its own (Workbench\App\Factors\TextMessage),
        // which only a user who adds one ever sees. And `partner`, a primary
        // factor of the app's own that signs in whoever a partner's one-time
        // token names (Workbench\App\Factors\Partner).
        Keyring::sso()->extend('contract-form-post', fn (array $config, string $name) => new FormPostProvider($name, $config));

        //
        // In passwordless mode (KEYRING_CONTRACT_PASSWORDLESS, which
        // contract/bin/run-php sets for tests/passwordless), there's no
        // password factor, emailed codes sign in (EmailCode::asSignIn()), and
        // registering takes no password. In email sign-in mode
        // (KEYRING_CONTRACT_EMAIL_SIGN_IN, for tests/email-sign-in), emailed
        // codes sign in beside the password.
        Keyring::factors(match (true) {
            self::passwordless() => [WebAuthn::passkeys(), Totp::class, RecoveryCodes::class, EmailCode::asSignIn()->withLink(), SingleSignOn::class, TextMessage::class, Partner::class],
            self::emailSignIn() => [Password::class, WebAuthn::passkeys(), Totp::class, RecoveryCodes::class, EmailCode::asSignIn()->withLink(), SingleSignOn::class, TextMessage::class, Partner::class],
            default => [Password::class, WebAuthn::passkeys(), Totp::class, RecoveryCodes::class, EmailCode::asExtraStep()->withLink(), SingleSignOn::class, TextMessage::class, Partner::class],
        });
        Keyring::createUsersUsing(self::passwordless() ? CreateUserWithoutPassword::class : CreateNewUser::class)
            ->resetUserPasswordsUsing(ResetUserPassword::class)
            ->updateUserPasswordsUsing(UpdateUserPassword::class)
            ->validateEmailChangesUsing(ValidateEmailChange::class);

        Event::listen(Registered::class, SendEmailVerificationNotification::class);

        // Each signal only for a request that names it in
        // X-Keyring-Test-Signals, so the other tests never see one fire.
        Keyring::risk()->signals(array_map(
            fn (string $signal, string $name) => new OnlyWhenAsked($name, $this->app->make($signal)),
            self::SIGNALS,
            array_keys(self::SIGNALS),
        ));
        // Someone whose name starts with "Admin" may sign in as anyone whose
        // name doesn't, as the Rust app has it.
        Keyring::allowImpersonationWhen(fn (User $impersonator, User $user) => str_starts_with($impersonator->name, 'Admin') && ! str_starts_with($user->name, 'Admin'));
        // Nobody whose name starts with "Private" has their sign in
        // remembered, as a consent record saying no would.
        Keyring::rememberLastLoginMethodWhen(fn (Request $request, User $user) => ! str_starts_with($user->name, 'Private'));
        // A policy only users with certain names notice: "Trusting" signs in
        // with the password alone on a device they trust, and "Wary" with
        // the password alone unless the new_device signal found something.
        // Everyone else has the default.
        Keyring::require(fn (User $user, Attempt $attempt) => match (true) {
            str_starts_with($user->name, 'Trusting') && $attempt->device()?->isTrusted() === true => Requirement::aal1(),
            str_starts_with($user->name, 'Wary') => $attempt->risk?->has('new_device') === true ? Requirement::aal2()->ifEnrolled() : Requirement::aal1(),
            default => Requirement::aal2()->ifEnrolled(),
        });
        // Who may sign in at all: anyone whose name doesn't start with
        // "Banished", as the Rust app has it.
        Keyring::allowSignInWhen(fn (User $user) => ! str_starts_with((string) $user->name, 'Banished'));
        // Who may have a password: anyone whose name doesn't start with
        // "Keyless", as the Rust and Go apps have it. The name hook renames a
        // user, so a test can turn their password off and on again.
        Keyring::allowPasswordsWhen(fn (User $user) => ! str_starts_with((string) $user->name, 'Keyless'));
        // A step of the app's own: anyone whose name starts with "Blocked"
        // is refused as a wrong password is.
        Keyring::pipeline(fn (Steps $steps) => $steps->after(ResolveDevice::class, RefuseBlocked::class));
        // The app's own name for its own user agent, KeyringContractApp, and
        // Keyring's reading of every other, as the Rust app has it.
        Keyring::describeDevicesUsing(fn (string $userAgent) => str_contains($userAgent, 'KeyringContractApp/') ? 'Contract App' : UserAgent::describe($userAgent));

        // Keyring's tables, and the users, cache and jobs tables of a new
        // Laravel app, which testbench's skeleton keeps, with a password a
        // user who signed up with a provider can do without.
        $this->loadMigrationsFrom([dirname(__DIR__, 3).'/database/migrations', default_migration_path(), dirname(__DIR__, 2).'/database/migrations']);

        $this->app->make(Kernel::class)->prependMiddleware(OtherProvider::class)->prependMiddleware(MoveClock::class);

        // Inertia, so an Inertia visit gets Keyring's pages as page objects.
        $this->app->make(Router::class)->pushMiddlewareToGroup('web', HandleInertiaRequests::class);

        // Pages that also serve guests: who is signed in, if anyone, and the
        // status flashed to the page. The docs pages are listed by a pattern.
        $page = fn () => response()->json([
            'user' => Auth::guard(config('keyring.guard'))->id(),
            'status' => session('status'),
        ]);

        Route::middleware('web')->get('/welcome', $page)->name('contract.welcome');
        Route::middleware('web')->get('/docs/{page}', $page)->name('contract.docs.page');
        // Pages of the app's own behind keyring.enrolled: one that needs a
        // second factor, and one that needs a phishing-resistant one.
        Route::middleware(['web', 'keyring.enrolled'])->get('/enrolled', fn () => new JsonResponse(['page' => 'enrolled']));
        Route::middleware(['web', 'keyring.enrolled:aal2,phishing-resistant'])->get('/enrolled/keys', fn () => new JsonResponse(['page' => 'keys']));
        // The pages password_change_url and enrollment_url name, behind
        // keyring.enrolled as a frontend's settings pages would be.
        Route::middleware(['web', 'keyring.enrolled'])->group(function () {
            Route::get('/settings/password', fn () => new JsonResponse(['page' => 'settings.password']));
            Route::get('/settings/security', fn () => new JsonResponse(['page' => 'settings.security']));
        });

        // Outside the web group: no session, cookies or CSRF token, so a hook
        // changes nothing about the browser a test is simulating.
        Route::prefix('_keyring-test')->group(function () {
            Route::post('/users', [TestHooksController::class, 'user']);
            Route::post('/totp', [TestHooksController::class, 'totp']);
            Route::post('/email-code', [TestHooksController::class, 'emailCode']);
            Route::post('/recovery-codes', [TestHooksController::class, 'recoveryCodes']);
            Route::post('/passkeys', [TestHooksController::class, 'passkey']);
            Route::post('/security-log', [TestHooksController::class, 'securityLog']);
            Route::post('/session-records', [TestHooksController::class, 'sessionRecords']);
            Route::post('/mail', [TestHooksController::class, 'mail']);
            Route::post('/password-hold', [TestHooksController::class, 'passwordHold']);
            Route::post('/support', [TestHooksController::class, 'support']);
            Route::post('/name', [TestHooksController::class, 'name']);
            Route::post('/partner-token', [TestHooksController::class, 'partnerToken']);
        });

        // A partner's callback of the app's own, which signs in with the
        // `partner` factor through Keyring's pipeline, as docs/sign-in-flow.md's
        // "Starting a Sign In Yourself" has it.
        Route::middleware(['web', 'guest'])
            ->post('/contract/partner/callback', fn (Request $request) => Keyring::attempt($request, Partner::KEY))
            ->block();

        // Signing up with the contract provider from routes of the app's
        // own, which sign people in with Keyring::attempt() and SignIn::as().
        Route::middleware('web')->group(function () {
            Route::get('/contract/sign-up', [SignUpController::class, 'start']);
            Route::get('/contract/sign-up/callback', [SignUpController::class, 'callback']);
        });

        // Signing out from a route of the app's own, past Keyring, with
        // Auth::logout() as an app's own sign-out would.
        Route::middleware('web')->post('/contract/logout', function (Request $request) {
            Auth::guard(config('keyring.guard'))->logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();

            return response()->noContent();
        });

        // Routes of the app's own behind the assurance middleware, for the
        // policy tests.
        Route::middleware('web')->group(function () {
            Route::get('/contract/aal2', fn () => ['reached' => true])->middleware('keyring:aal2');
            Route::get('/contract/aal2-device-bound', fn () => ['reached' => true])->middleware('keyring:aal2,device-bound');
        });

        // Every email the array mailer is given, kept in a file next to the
        // database for the mail hook: the built-in server forgets the
        // mailer's own list at the end of each request.
        Event::listen(MessageSent::class, function (MessageSent $event) {
            $message = $event->message;

            file_put_contents(self::mailPath(), json_encode([
                'to' => array_map(fn (Address $address) => Str::lower($address->getAddress()), $message->getTo()),
                'subject' => $message->getSubject(),
                'text' => $message->getTextBody(),
                'html' => $message->getHtmlBody(),
            ]).PHP_EOL, FILE_APPEND | LOCK_EX);
        });

        // Every request comes from 127.0.0.1, so the form routes' limit on
        // one address would be reached by the suite as a whole, as the
        // sign-in limit would. Keyring's own "keyring" limiter, with the
        // address's raised out of the way. A signed-in user's six a minute
        // still apply.
        $this->callAfterResolving(RateLimiter::class, function (RateLimiter $limiter) {
            $limiter->for('keyring', function (Request $request) {
                $user = Auth::guard(config('keyring.guard'))->user();

                return $user === null
                    ? Limit::perMinute(10000)->by((string) $request->ip())->response(new TooManyAttempts('keyring'))
                    : Limit::perMinute(6)->by('user:'.$user->getMorphClass().':'.$user->getAuthIdentifier())->response(new TooManyAttempts('keyring'));
            });

            // Passkey options and every trip to the identity provider and
            // back count against one address, so the suite as a whole would
            // reach the sixty a minute too.
            $limiter->for('keyring-login-options', fn (Request $request) => Limit::perMinute(10000)
                ->by((string) $request->ip())
                ->response(new TooManyAttempts('keyring-login-options')));

            // And the pages emailed links open, sixty a minute too.
            $limiter->for('keyring-pages', fn (Request $request) => Limit::perMinute(10000)
                ->by((string) $request->ip())
                ->response(new TooManyAttempts('keyring-pages')));
        });
    }

    /**
     * Whether the app runs in passwordless mode: no password factor, and
     * emailed codes that sign in.
     */
    public static function passwordless(): bool
    {
        return getenv('KEYRING_CONTRACT_PASSWORDLESS') === '1';
    }

    /**
     * Whether the app runs in email sign-in mode: the usual app, but with
     * emailed codes that sign in beside the password, in place of the step
     * after it.
     */
    public static function emailSignIn(): bool
    {
        return getenv('KEYRING_CONTRACT_EMAIL_SIGN_IN') === '1';
    }

    /**
     * Where the contract app keeps the email it sends: next to its database.
     */
    public static function mailPath(): string
    {
        return getenv('KEYRING_CONTRACT_DATABASE').'.mail';
    }
}
