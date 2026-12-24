<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Uri;
use Keyring\Changes\PasswordHolds;
use Keyring\Contracts\Responses\PasswordChangeRequiredResponse;
use Keyring\Enums\Purpose;
use Keyring\Facades\Keyring;
use Keyring\Factors\SingleSignOn;
use Keyring\Impersonation\Impersonation;
use Keyring\KeyringManager;
use Keyring\Login\AttemptStore;
use Keyring\Login\Detours;
use Keyring\Sso\PendingAuthorizations;
use Symfony\Component\HttpFoundation\Response;

/**
 * Keeps a user who has to choose a new password (Keyring::requirePasswordChange(),
 * or a risk response) on the page where they do, keyring.password_change_url,
 * until they have. Guests are let through, so it sits in the web group next
 * to the session middleware. So is a browser impersonating someone: only
 * the user can choose their password.
 */
class RequirePasswordChange
{
    /**
     * Routes they still need: changing the password, the confirmation that
     * takes (a link at an identity provider the confirm page offers
     * included), signing out and verifying their email. An app adds its own
     * in keyring.password_change_except.
     *
     * @var list<string>
     */
    protected array $except = ['user-password.update', 'user-password.destroy', 'keyring.confirm.*', 'keyring.sso.confirm', 'logout', 'verification.*'];

    public function __construct(
        protected KeyringManager $keyring,
        protected PasswordHolds $holds,
        protected Detours $detours,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $user = $this->keyring->guard()->user();

        if (! $user instanceof Model || ! $request->hasSession() || $this->isExcepted($request) || app(Impersonation::class)->active($request) || ! $this->holds->holdsSession($user)) {
            return $next($request);
        }

        // Saved here rather than in the response, so an app's own response
        // gets it too: the new password carries them on to it.
        $this->detours->remember($request, Detours::PASSWORD_CHANGE);

        return $this->keyring->response(PasswordChangeRequiredResponse::class)->toResponse($request);
    }

    /**
     * The page they're sent to is let through for every method, so a form
     * that posts back to its own address works too.
     */
    protected function isExcepted(Request $request): bool
    {
        $url = config('keyring.password_change_url');

        return $request->routeIs(...$this->except, ...$this->appExcepted())
            || $this->confirmsAtProvider($request)
            || ($url !== null && $request->is(Uri::of($url)->path()));
    }

    /**
     * Whether this is an identity provider's callback for a confirm this
     * browser started. One whose request expired is let through too, as is
     * one this browser has no request for (used already, or never its own)
     * while a confirm is in progress, as the callback takes that for a
     * confirm: none of them can finish, and the callback only answers them
     * with a failure that sends the user back to the confirm page.
     *
     * Its callback for a link stays held, as starting one is: a link is a
     * new sign-in method, and the password that might have let someone in
     * is still the one they have.
     */
    protected function confirmsAtProvider(Request $request): bool
    {
        $provider = $request->route('provider');

        if (! $request->routeIs('keyring.sso.callback') || ! is_string($provider) || ! Keyring::sso()->has($provider)) {
            return false;
        }

        // Read as the callback reads it: a provider that posts back has its
        // state in what the one-time key holds, not the query string.
        $state = Keyring::sso()->received($request, $provider)['state'] ?? null;

        if (! is_string($state) || $state === '') {
            return false;
        }

        $pending = app(PendingAuthorizations::class)->peek($state);

        return $pending === null
            ? app(AttemptStore::class)->current(Purpose::Confirm) !== null
            : $pending->purpose === SingleSignOn::CONFIRM;
    }

    /**
     * The route names in keyring.password_change_except. An entry that isn't one is
     * skipped, and anything but an array, from a config cached before the
     * option existed say, means no routes, rather than an error on every
     * signed-in request.
     *
     * @return list<string>
     */
    protected function appExcepted(): array
    {
        $routes = config('keyring.password_change_except');

        return is_array($routes)
            ? array_values(array_filter($routes, fn (mixed $route) => is_string($route) && $route !== ''))
            : [];
    }
}
