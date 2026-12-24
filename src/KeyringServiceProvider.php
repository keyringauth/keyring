<?php

declare(strict_types=1);

namespace Keyring;

use Illuminate\Auth\Events\CurrentDeviceLogout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Cache\RateLimiter;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Auth\CanResetPassword;
use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Foundation\CachesConfiguration;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Cookie\Middleware\EncryptCookies;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Console\AboutCommand;
use Illuminate\Http\Request;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Session\SessionManager;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use InvalidArgumentException;
use Keyring\Activity\DispatchLaravelEvents;
use Keyring\Activity\RecordSecurityEvents;
use Keyring\Concerns\SkipsReplacedSessions;
use Keyring\Contracts\LocatesIps;
use Keyring\Contracts\Responses;
use Keyring\Contracts\SessionRegistry;
use Keyring\Contracts\TrustsAuthenticators;
use Keyring\Exceptions\EmailVerificationRequired;
use Keyring\Exceptions\MissingAction;
use Keyring\Exceptions\UnknownFeature;
use Keyring\Http\Middleware\AuthenticateSession;
use Keyring\Http\Middleware\RefuseWhileImpersonating;
use Keyring\Http\Middleware\RequireAssurance;
use Keyring\Http\Middleware\RequireEnrollment;
use Keyring\Http\Middleware\RequireFreshVerification;
use Keyring\Http\Middleware\RequireOwner;
use Keyring\Http\Middleware\RequirePasswordChange;
use Keyring\Http\Middleware\RequirePasswords;
use Keyring\Http\Middleware\StartSession as KeyringStartSession;
use Keyring\Http\Middleware\ThrottleForms;
use Keyring\Http\Middleware\ValidateSignature;
use Keyring\Http\Responses as DefaultResponses;
use Keyring\LastLoginMethod\LastLoginMethod;
use Keyring\Login\VerificationLink;
use Keyring\Notifications\SendSecurityNotifications;
use Keyring\Risk\RiskLocks;
use Keyring\Sessions\SessionRegistryManager;
use Keyring\Sessions\Sessions;
use Keyring\Sessions\Sweep;
use Keyring\Support\Duration;
use Keyring\Support\PasswordRules;
use Keyring\Support\TooManyAttempts;
use Keyring\Support\Url;
use Keyring\WebAuthn\ConfiguredRoots;
use ReflectionClass;
use ReflectionMethod;

class KeyringServiceProvider extends ServiceProvider
{
    /**
     * The app's actions, and how to register each.
     *
     * @var array<class-string, string>
     */
    protected const array ACTIONS = [
        Contracts\CreatesNewUsers::class => 'createUsersUsing',
        Contracts\ResetsUserPasswords::class => 'resetUserPasswordsUsing',
        Contracts\UpdatesUserPasswords::class => 'updateUserPasswordsUsing',
        Contracts\ValidatesEmailChanges::class => 'validateEmailChangesUsing',
    ];

    /**
     * For each session middleware class looked at, whether it runs
     * SkipsReplacedSessions.
     *
     * @var array<class-string, bool>
     */
    protected array $runsTrait = [];

    /**
     * Keyring's own answer for each response contract, until the app swaps
     * one with Keyring::respondWith().
     *
     * @var array<class-string, class-string>
     */
    public array $bindings = [
        Responses\AuthenticatedResponse::class => DefaultResponses\AuthenticatedResponse::class,
        Responses\ChallengeResponse::class => DefaultResponses\ChallengeResponse::class,
        Responses\FailedResponse::class => DefaultResponses\FailedResponse::class,
        Responses\LockoutResponse::class => DefaultResponses\LockoutResponse::class,
        Responses\LogoutResponse::class => DefaultResponses\LogoutResponse::class,
        Responses\RegisterResponse::class => DefaultResponses\RegisterResponse::class,
        Responses\StatusResponse::class => DefaultResponses\StatusResponse::class,
        Responses\SignedOutResponse::class => DefaultResponses\SignedOutResponse::class,
        Responses\SignInToVerifyResponse::class => DefaultResponses\SignInToVerifyResponse::class,
        Responses\ConfirmationRequiredResponse::class => DefaultResponses\ConfirmationRequiredResponse::class,
        Responses\EnrollmentRequiredResponse::class => DefaultResponses\EnrollmentRequiredResponse::class,
        Responses\PasswordChangeRequiredResponse::class => DefaultResponses\PasswordChangeRequiredResponse::class,
        Responses\VerifiedResponse::class => DefaultResponses\VerifiedResponse::class,
    ];

    public function register(): void
    {
        $this->mergeConfig();

        // Keyring's services say how long they live themselves, with
        // #[Singleton] or #[Scoped]. These need building a particular way.
        $this->app->bind(RiskLocks::class, fn (Application $app) => new RiskLocks($app->make('cache')->store(config('keyring.risk.store'))));
        $this->app->bind(SessionRegistry::class, fn (Application $app) => $app->make(SessionRegistryManager::class)->driver());
        $this->app->bind(LocatesIps::class, fn (Application $app) => $app->make(config('keyring.devices.locator')));
        $this->app->bind(TrustsAuthenticators::class, ConfiguredRoots::class);

        // The app registers its own actions; say how when it hasn't.
        foreach (self::ACTIONS as $contract => $method) {
            $this->app->bindIf($contract, fn () => throw MissingAction::for($contract, $method));
        }

        $this->registerSessionMiddleware();
    }

    public function boot(): void
    {
        // A misspelt feature would otherwise just be off.
        if (($unknown = array_values(array_diff(config('keyring.features'), Features::all()))) !== []) {
            throw UnknownFeature::in($unknown);
        }

        // A lifetime that isn't a duration would only show at the first
        // impersonation.
        if (Features::enabled(Features::impersonation())) {
            $this->checkDuration('keyring.impersonation.lifetime', '1h', 1, 'Set it to a duration longer than nothing, such as "1h" or "30m", or to null for an hour.');
        }

        if (Features::enabled(Features::lastLoginMethod())) {
            $this->checkDuration('keyring.last_login_method.cookie_lifetime', '30d', 60, 'Set it to a duration of a minute or more, such as "30d", or to null for 30 days.');
            $this->checkLastLoginMethodCookie();

            EncryptCookies::except(config('keyring.last_login_method.cookie') ?? [LastLoginMethod::COOKIE, '__Host-'.LastLoginMethod::COOKIE, '__Secure-'.LastLoginMethod::COOKIE]);
        }

        // Registration that hides who has an account leaves new users signed
        // out until they verify their address. Without the feature none ever
        // could, so say so now rather than at the first registration.
        if ($this->app->make(KeyringManager::class)->hidesRegisteredAddresses() && ! Features::enabled(Features::emailVerification())) {
            throw EmailVerificationRequired::forHiddenRegistration();
        }

        // And a password minimum under eight would only show once someone
        // chose a password that short.
        PasswordRules::min(withMfa: true);
        PasswordRules::min(withMfa: false);

        $this->loadTranslationsFrom(__DIR__.'/../lang', 'keyring');

        $this->registerMiddleware();
        $this->registerListeners();
        $this->configureEmailLinks();
        $this->configureRateLimiting();
        $this->configureRememberMe();

        if (config('keyring.routes')) {
            $this->registerRoutes();
        }

        if ($this->app->runningInConsole()) {
            $this->registerPublishing();
            $this->registerAboutSection();
            $this->schedulePruning();
        }
    }

    protected function registerMiddleware(): void
    {
        $router = $this->app->make('router');

        $router->aliasMiddleware('keyring', RequireAssurance::class);
        $router->aliasMiddleware('keyring.fresh', RequireFreshVerification::class);
        $router->aliasMiddleware('keyring.owner', RequireOwner::class);
        $router->aliasMiddleware('keyring.session', AuthenticateSession::class);
        $router->aliasMiddleware('keyring.enrolled', RequireEnrollment::class);
        $router->aliasMiddleware('keyring.password', RequirePasswordChange::class);
        $router->aliasMiddleware('keyring.signed', ValidateSignature::class);
        $router->aliasMiddleware('keyring.throttle', ThrottleForms::class);
        $router->aliasMiddleware('keyring.not-impersonating', RefuseWhileImpersonating::class);

        // An app without passwords answers the password routes with a 404
        // before anything asks who's signed in or how recently, as the
        // other ports do: a guest gets the 404, not a 401.
        $this->app->make(HttpKernel::class)->addToMiddlewarePriorityBefore(AuthenticatesRequests::class, RequirePasswords::class);

        if (config('keyring.sessions.middleware')) {
            $this->app->make(HttpKernel::class)->appendMiddlewareToGroup('web', AuthenticateSession::class);
            $this->app->make(HttpKernel::class)->appendMiddlewareToGroup('web', RequirePasswordChange::class);
        }
    }

    /**
     * Keyring's StartSession in place of Laravel's, wherever it's resolved:
     * the "web" group, Sanctum's stateful API, and any package that lists
     * Laravel's class. So no route's session is saved by a request sent
     * before another replaced it, and bearer tokens work. An app's own
     * subclass of Laravel's is left as it is, with a warning unless it runs
     * SkipsReplacedSessions, as is Laravel's own with "overlapping_requests"
     * and bearer tokens both off. An instance the app puts in the container
     * itself skips both, and is only warned about once Keyring replaces a
     * session it started (ReplacedSessions).
     */
    protected function registerSessionMiddleware(): void
    {
        $this->app->extend(StartSession::class, fn (StartSession $middleware, Application $app) => $middleware::class === StartSession::class && $this->needsKeyringSessionMiddleware()
            ? new KeyringStartSession($app->make(SessionManager::class), fn () => $app->make(CacheFactory::class))
            : $middleware);

        $this->app->afterResolving(StartSession::class, function (StartSession $middleware) {
            if ($this->needsKeyringSessionMiddleware() && ! $this->skipsReplacedSessions($middleware)) {
                $this->warnOfOwnSessionMiddleware($middleware);
            }
        });
    }

    /**
     * Whether sessions need starting by Keyring's StartSession: to keep
     * overlapping requests from undoing a sign in, or for bearer tokens.
     */
    protected function needsKeyringSessionMiddleware(): bool
    {
        return config('keyring.sessions.overlapping_requests') || Features::enabled(Features::bearerTokens());
    }

    /**
     * Whether the middleware runs Keyring's SkipsReplacedSessions, once for
     * each class. It has to use the trait, and no class that uses the trait
     * may declare one of the methods the trait adds or relies on itself: a
     * class's own method wins over its trait's, and hides it. One declared
     * in a class below, which can call it as its parent, or in a class
     * above, which the trait's wins over or, for handleStatefulRequest(),
     * which the trait calls through, is fine. Whether an override calls its
     * parent isn't looked at.
     */
    protected function skipsReplacedSessions(StartSession $middleware): bool
    {
        return $this->runsTrait[$middleware::class] ??= (function () use ($middleware) {
            if (! in_array(SkipsReplacedSessions::class, class_uses_recursive($middleware), true)) {
                return false;
            }

            $trait = new ReflectionClass(SkipsReplacedSessions::class)->getFileName();

            foreach (['handle', 'startSession', 'handleStatefulRequest', 'saveSession', 'shouldSave', 'removeCookies'] as $name) {
                $method = new ReflectionMethod($middleware, $name);

                if ($method->getFileName() !== $trait && in_array(SkipsReplacedSessions::class, class_uses($method->getDeclaringClass()->getName()), true)) {
                    return false;
                }
            }

            return true;
        })();
    }

    /**
     * Say in the log that the app starts its sessions with a StartSession
     * of its own, once for what overlapping requests lose and once for
     * bearer tokens: each once a day where the default cache store is
     * shared by every process, and otherwise once in each process.
     */
    protected function warnOfOwnSessionMiddleware(StartSession $middleware): void
    {
        $class = $middleware::class;

        if (config('keyring.sessions.overlapping_requests') && rescue(fn () => cache()->add('keyring:own-start-session:'.sha1($class), true, 86400), true, report: false)) {
            rescue(fn () => logger()->warning("The app starts sessions with its own {$class}, so Keyring can't stop a request sent before a sign in, step-up or sign-out from undoing it. Extend Keyring\\Http\\Middleware\\StartSession instead, or use Keyring\\Concerns\\SkipsReplacedSessions in it. See \"Requests That Overlap a Sign In\" in Keyring's docs."), report: false);
        }

        if (Features::enabled(Features::bearerTokens()) && rescue(fn () => cache()->add('keyring:own-start-session-bearer:'.sha1($class), true, 86400), true, report: false)) {
            rescue(fn () => logger()->warning("Keyring's bearer session tokens are on, but the app starts sessions with its own {$class}, which doesn't read them, so a request that sends or asks for a token gets a cookie session and no token. Extend Keyring\\Http\\Middleware\\StartSession instead, or use Keyring\\Concerns\\SkipsReplacedSessions in it. See \"Bearer Tokens\" in Keyring's headless frontends docs."), report: false);
        }
    }

    /**
     * The app's config over Keyring's defaults, key by key, so an app that
     * copies part of an option (one of the session timeouts) keeps the rest.
     * Laravel's mergeConfigFrom() only goes one level deep. Lists, like the
     * features, are replaced whole.
     */
    protected function mergeConfig(): void
    {
        if ($this->app instanceof CachesConfiguration && $this->app->configurationIsCached()) {
            return;
        }

        $config = $this->app->make('config');
        $config->set('keyring', self::merge(require __DIR__.'/../config/keyring.php', $config->get('keyring', [])));
    }

    /**
     * @param  array<array-key, mixed>  $defaults
     * @param  array<array-key, mixed>  $overrides
     * @return array<array-key, mixed>
     */
    protected static function merge(array $defaults, array $overrides): array
    {
        foreach ($overrides as $key => $value) {
            $default = $defaults[$key] ?? null;

            $defaults[$key] = is_array($value) && is_array($default) && ! array_is_list($value) && ! array_is_list($default)
                ? self::merge($default, $value)
                : $value;
        }

        return $defaults;
    }

    protected function registerListeners(): void
    {
        Event::subscribe(RecordSecurityEvents::class);
        Event::subscribe(SendSecurityNotifications::class);
        Event::subscribe(DispatchLaravelEvents::class);
        Event::listen(Login::class, [Sessions::class, 'markRecalled']);
        Event::listen([Logout::class, CurrentDeviceLogout::class], [Sessions::class, 'signedOut']);
        Event::listen(Events\Authenticated::class, [VerificationLink::class, 'signedIn']);
        Event::listen(Events\Authenticated::class, [LastLoginMethod::class, 'signedIn']);
        Event::listen(Events\PasswordReset::class, [VerificationLink::class, 'passwordReset']);
    }

    /**
     * Laravel's verification and reset emails, with links built from APP_URL
     * rather than the request's Host header. Apps that set their own URL
     * callbacks keep them.
     */
    protected function configureEmailLinks(): void
    {
        if (Features::enabled(Features::emailVerification()) && VerifyEmail::$createUrlCallback === null) {
            VerifyEmail::createUrlUsing(fn (MustVerifyEmail&Model $notifiable) => Url::signed(
                'verification.verify',
                now()->addMinutes((int) config('auth.verification.expire', 60)),
                ['id' => $notifiable->getKey(), 'hash' => sha1($notifiable->getEmailForVerification())],
            ));
        }

        if (Features::enabled(Features::resetPasswords()) && ResetPassword::$createUrlCallback === null) {
            ResetPassword::createUrlUsing(fn (CanResetPassword $notifiable, string $token) => Url::route('password.reset', [
                'token' => $token,
                config('keyring.email') => $notifiable->getEmailForPasswordReset(),
            ]));
        }
    }

    /**
     * The limit on Keyring's form routes (registration, resets, enrollment),
     * on a password change and signing out everywhere else, on the pages
     * emailed links open, on usernameless login options and on provider
     * notifications. Define your own "keyring", "keyring-session-changes",
     * "keyring-pages", "keyring-login-options" or "keyring-provider-notifications"
     * limiter to change them. Each answers a refused request with
     * TooManyAttempts, which is Laravel's 429 and what gets the
     * refusal into the security log.
     *
     * The two keyed on the user are applied with keyring.throttle
     * (ThrottleForms), not Laravel's throttle middleware, so they count a
     * request only once Keyring has accepted its session and the route's
     * other checks have let it through.
     */
    protected function configureRateLimiting(): void
    {
        // Once the rate limiter is asked for, not now: building it takes its
        // cache store, and a provider that boots after this one may be what
        // registers that store (Octane's "octane" store).
        $this->callAfterResolving(RateLimiter::class, function (RateLimiter $limiter) {
            $limiter->for('keyring', fn (Request $request) => Limit::perMinute(6)
                ->by($this->formLimiterKey($request))
                ->response(new TooManyAttempts('keyring')));

            // The changes a signed-in session makes to the account: a password
            // change, and signing out everywhere else (which leaves a revoked
            // record behind for each session it ends). They're what the owner
            // reaches for when someone else is signed in, so they don't draw
            // on the six a minute another session of the user's can spend on
            // the cheap routes: each session gets its own six, kept across the
            // new records it moves to. A thief could get more by signing in
            // again and again, though, and a password change takes guesses at
            // the current password. So the user also has a ceiling for all
            // their sessions together, thirty a minute: five sessions' worth,
            // more than an owner makes by hand, and low enough to keep
            // guessing slow.
            //
            // The limiter runs after the session middleware, so a request on
            // a record that has ended, such as an old copy of a cookie
            // session sent again until the cookie runs out, is signed out
            // before it's counted. Where an app left that middleware off
            // these routes, such a request draws on a count of its own, so it
            // can't spend the owner's six, or the thirty: six a minute, for
            // every ended record of the user's together.
            $limiter->for('keyring-session-changes', function (Request $request) {
                $session = $request->hasSession() ? $this->app->make(Sessions::class)->current($request) : null;
                $user = $this->formLimiterKey($request);
                $response = new TooManyAttempts('keyring-session-changes');

                if ($request->hasSession() && is_string($request->session()->get(Sessions::KEY)) && ! $session?->isActive(now()->getTimestamp())) {
                    return Limit::perMinute(6)->by($user.'|ended')->response($response);
                }

                return [
                    Limit::perMinute(6)->by($user.'|'.($session?->origin() ?? 'none'))->response($response),
                    Limit::perMinute(30)->by($user)->response($response),
                ];
            });

            // The pages emailed links open. They only show a button, and one
            // person can open several at once (both ends of an email change),
            // so they don't draw on the six a minute their buttons are held to.
            $limiter->for('keyring-pages', fn (Request $request) => Limit::perMinute(60)
                ->by($request->ip())
                ->response(new TooManyAttempts('keyring-pages')));

            // The login page asks for these on every load, for passkey autofill,
            // and an office shares one address, so six a minute would be too few.
            // One a second still limits how many challenges a script can make.
            // Sending a user to an identity provider to sign in draws on it too.
            $limiter->for('keyring-login-options', fn (Request $request) => Limit::perMinute(60)
                ->by($request->ip())
                ->response(new TooManyAttempts('keyring-login-options')));

            // An identity provider's server-to-server notifications, which
            // come from a few of its addresses for every user it has.
            $limiter->for('keyring-provider-notifications', fn (Request $request) => Limit::perMinute(600)
                ->by($request->ip())
                ->response(new TooManyAttempts('keyring-provider-notifications')));
        });
    }

    /**
     * The last login method's cookie is left out of cookie encryption, so a
     * name it shares with the session cookie or another of Keyring's would
     * send that one unencrypted too, and its value would be overwritten.
     */
    protected function checkLastLoginMethodCookie(): void
    {
        $name = config('keyring.last_login_method.cookie');

        if ($name === null) {
            return;
        }

        $taken = collect([config('session.cookie'), config('keyring.devices.cookie'), 'known_device', config('keyring.sessions.remember_cookie'), 'remembered_session', 'known_browser'])
            ->filter(fn (mixed $taken) => is_string($taken) && $taken !== '')
            ->flatMap(fn (string $taken) => [$taken, '__Host-'.$taken, '__Secure-'.$taken]);

        if ($taken->contains($name)) {
            throw new InvalidArgumentException(sprintf(
                'Keyring\'s [keyring.last_login_method.cookie] option is %s, which another cookie has: the session\'s, the device\'s or "remember me"\'s. Set it to a name of its own, or to null for last_login_method.',
                json_encode($name),
            ));
        }
    }

    /**
     * A duration that isn't one, or is shorter than it may be, would only
     * show the first time its feature is used, so it's refused as the app
     * boots instead.
     */
    protected function checkDuration(string $option, string $default, int $atLeast, string $advice): void
    {
        $duration = config($option) ?? $default;
        $seconds = is_string($duration) || is_int($duration) ? rescue(fn () => Duration::seconds($duration), 0, report: false) : 0;

        if ($seconds < $atLeast) {
            throw new InvalidArgumentException(sprintf('Keyring\'s [%s] option is %s. %s', $option, json_encode($duration), $advice));
        }
    }

    /**
     * Who the form limiters count a request against: the signed-in user, by
     * model as well as ID so two kinds of account with the same ID don't
     * share a count, or else the IP address.
     */
    protected function formLimiterKey(Request $request): string
    {
        $user = $this->app->make(KeyringManager::class)->guard()->user();

        return $user === null ? (string) $request->ip() : 'user:'.$user->getMorphClass().':'.$user->getAuthIdentifier();
    }

    /**
     * Ask the browser to keep the "remember me" cookie no longer than a
     * session lasts: Laravel's default is 400 days. An app that sets its
     * guard's "remember" keeps its own. This is only how long the browser
     * holds it. What stops it working is the session it was issued with
     * ending (AuthenticateSession).
     */
    protected function configureRememberMe(): void
    {
        $key = 'auth.guards.'.config('keyring.guard').'.remember';

        if (config($key) === null) {
            config([$key => intdiv(Duration::seconds(config('keyring.sessions.absolute') ?? '30d'), 60)]);
        }
    }

    protected function registerRoutes(): void
    {
        if ($this->app->routesAreCached()) {
            return;
        }

        Route::prefix(config('keyring.prefix'))
            ->domain(config('keyring.domain'))
            ->group(fn () => $this->app->make(KeyringManager::class)->routes());
    }

    /**
     * Keyring's setup in `php artisan about`.
     */
    protected function registerAboutSection(): void
    {
        AboutCommand::add('Keyring', fn () => [
            'Guard' => config('keyring.guard'),
            'Factors' => $this->app->make(KeyringManager::class)->registered()->keys()->implode(', '),
            'Features' => implode(', ', config('keyring.features')) ?: 'none',
            'Session registry' => config('keyring.sessions.driver'),
        ]);
    }

    /**
     * Run keyring:prune every day, so what Keyring keeps is deleted when its
     * time is up without the app having to remember to schedule it. Added
     * once the schedule is asked for, which only scheduler commands do. Set
     * "prune_at" to null to schedule it yourself.
     */
    protected function schedulePruning(): void
    {
        $this->callAfterResolving(Schedule::class, function (Schedule $schedule) {
            // Before the prune, which leaves what the sweep has still to do.
            // One at a time, on one server: two would wait for each other's
            // rows, and the second find nothing left. The lock that says one
            // is running lasts a few runs, not Laravel's day, so a server
            // that dies mid-sweep doesn't stop the sweep for longer than it
            // keeps trying for. A setting it can't use only leaves it off,
            // with a warning: it never stops the app's whole schedule.
            // Once a day: the schedule is read every minute.
            if (($problem = Sweep::problem()) !== null && rescue(fn () => cache()->add('keyring:sweep:problem:'.sha1($problem), true, Sweep::GIVE_UP_AFTER), true, report: false)) {
                rescue(fn () => logger()->warning($problem), report: false);
            }

            if (($every = Sweep::every()) !== null) {
                $schedule->command(Console\SweepCommand::class)->cron(Sweep::cron($every))->withoutOverlapping(Sweep::lockFor($every))->onOneServer();
            }

            if (($at = config('keyring.prune_at')) !== null) {
                $schedule->command(Console\PruneCommand::class)->dailyAt($at);
            }
        });
    }

    protected function registerPublishing(): void
    {
        $this->commands([Console\InstallCommand::class, Console\ImportCommand::class, Console\PruneCommand::class, Console\SignOutCommand::class, Console\SweepCommand::class]);

        $this->publishes([__DIR__.'/../config/keyring.php' => config_path('keyring.php')], 'keyring-config');
        $this->publishesMigrations([__DIR__.'/../database/migrations' => database_path('migrations')], 'keyring-migrations');
        $this->publishes([__DIR__.'/../lang' => $this->app->langPath('vendor/keyring')], 'keyring-lang');
    }
}
