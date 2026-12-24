<?php

declare(strict_types=1);

namespace Keyring\LastLoginMethod;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Keyring\Contracts\PrimaryFactor;
use Keyring\Events\Authenticated;
use Keyring\Factors\SingleSignOn;
use Keyring\Features;
use Keyring\KeyringManager;
use Keyring\Support\Cookies;
use Keyring\Support\Duration;

/**
 * The method a browser last signed in with, with Features::lastLoginMethod():
 * the factor key that started the sign in, or "sso:" and the provider's
 * name. It's kept in a cookie rather than on the account, since the login
 * page that shows it doesn't know who's there yet. The cookie is never
 * encrypted, so the page's scripts can read it, and every value is checked
 * against what the login page offers before it's used.
 */
class LastLoginMethod
{
    /** The cookie's name, before any prefix. */
    public const string COOKIE = 'last_login_method';

    public function __construct(
        protected KeyringManager $keyring,
    ) {}

    /**
     * Once a sign in completes, remember what started it, unless the app
     * says not to, in which case the browser's cookie goes too. Anything
     * that throws on the way, the app's callback included, is reported and
     * sets nothing: the user is already signed in, and that mustn't fail
     * over a hint.
     */
    public function signedIn(Authenticated $event): void
    {
        if (Features::enabled(Features::lastLoginMethod())) {
            rescue(fn () => $this->remember($event));
        }
    }

    /**
     * Set the cookie for the sign in, or take it back when the app says
     * not to. A callback that throws counts as a no.
     */
    protected function remember(Authenticated $event): void
    {
        $verification = $event->attempt->verifications[0] ?? null;
        $user = $event->attempt->user();

        $method = match (true) {
            $verification === null => null,
            $verification->factor === SingleSignOn::KEY => SingleSignOn::KEY.':'.$this->keyring->authenticatorModel()::query()->ownedBy($user)->find($verification->authenticator)?->meta('provider'),
            default => $verification->factor,
        };

        if ($method === null || ! $this->offered($method)) {
            return;
        }

        $request = request();

        if (! rescue(fn () => $this->keyring->remembersLastLoginMethod($request, $user, $method), false)) {
            $this->forget($request);

            return;
        }

        Cookies::queue(
            $request,
            $this->cookie(),
            $method,
            minutes: intdiv(Duration::seconds(config('keyring.last_login_method.cookie_lifetime') ?? '30d'), 60),
            httpOnly: config('keyring.last_login_method.http_only') === true,
        );
    }

    /**
     * The method the browser last signed in with, or null when it has none
     * the login page still offers. Nothing is read with the feature off.
     * Nor is the cookie from before the app was served over HTTPS, under the
     * name without its prefix: another subdomain could have set that one,
     * and all that's lost is the hint until the next sign in.
     */
    public function for(Request $request): ?string
    {
        if (! Features::enabled(Features::lastLoginMethod())) {
            return null;
        }

        $method = $request->cookie($this->cookie());

        return is_string($method) && $this->offered($method) ? $method : null;
    }

    /**
     * Have the browser drop the cookie with the response.
     */
    public function forget(Request $request): void
    {
        Cookies::forget($request, $this->cookie());
    }

    /**
     * "last_login_method.cookie", or last_login_method with the prefix the
     * app's setup allows: __Host-last_login_method over HTTPS.
     */
    public function cookie(): string
    {
        return Cookies::name(config('keyring.last_login_method.cookie'), self::COOKIE);
    }

    /**
     * Whether the login page offers the method: a registered factor that
     * can start a sign in, or a provider the SingleSignOn factor has a
     * button for, which takes its routes and a provider that can be built.
     * Anything else, such as a value someone planted in the browser, counts
     * for nothing.
     */
    protected function offered(string $method): bool
    {
        if (str_starts_with($method, SingleSignOn::KEY.':')) {
            $provider = substr($method, strlen(SingleSignOn::KEY) + 1);

            return $this->keyring->hasFactor(SingleSignOn::KEY)
                && Route::has('keyring.sso.redirect')
                && rescue(fn () => $this->keyring->sso()->provider($provider), report: false) !== null;
        }

        if ($method === SingleSignOn::KEY || ! $this->keyring->hasFactor($method)) {
            return false;
        }

        $factor = $this->keyring->factor($method);

        return $factor instanceof PrimaryFactor && $factor->startsLogin();
    }
}
