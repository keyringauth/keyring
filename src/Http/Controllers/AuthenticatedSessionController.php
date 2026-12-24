<?php

declare(strict_types=1);

namespace Keyring\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Keyring\Contracts\DiscoverableFactor;
use Keyring\Contracts\Responses\LogoutResponse;
use Keyring\Enums\SessionEndReason;
use Keyring\Events\LoggedOut;
use Keyring\Factors\EmailCode;
use Keyring\Factors\Password;
use Keyring\Factors\SingleSignOn;
use Keyring\Features;
use Keyring\Http\Controllers\Concerns\RespondsWithStatus;
use Keyring\KeyringManager;
use Keyring\Login\EmailSignIns;
use Keyring\Login\SignIn;
use Keyring\Sessions\Sessions;

class AuthenticatedSessionController
{
    use RespondsWithStatus;

    public function __construct(
        protected KeyringManager $keyring,
    ) {}

    public function create(Request $request): mixed
    {
        return $this->keyring->render('login', [
            'canResetPassword' => $this->keyring->resetsPasswords(),
            'canRegister' => Route::has('register'),
            'canSignInWithPassword' => $this->keyring->hasFactor(Password::KEY),
            'emailSignIn' => $this->emailSignIn(),
            'status' => $this->statusMessage($request),
            'providers' => $this->providers(),
            ...(Features::enabled(Features::lastLoginMethod()) ? ['lastLoginMethod' => $this->keyring->lastLoginMethod($request)] : []),
        ]);
    }

    /**
     * While codes sent to the address sign in (EmailCode::asSignIn()): how
     * long they are, and whether this browser has asked for one, with when
     * it stops working. The same for an address with an account and one
     * without, since the browser asked for both alike. Null otherwise.
     *
     * @return array{length: int, sent: bool, expiresAt: ?string}|null
     */
    protected function emailSignIn(): ?array
    {
        $factor = $this->keyring->hasFactor(EmailCode::KEY) ? $this->keyring->factor(EmailCode::KEY) : null;

        if (! $factor instanceof EmailCode || ! $factor->signsIn()) {
            return null;
        }

        $pending = app(EmailSignIns::class)->current();

        return [
            'length' => $factor->length(),
            'sent' => $pending !== null,
            'expiresAt' => $pending === null ? null : date(DATE_ATOM, $pending['code_expires_at']),
        ];
    }

    /**
     * The identity providers to offer buttons for, once the SingleSignOn
     * factor is registered: each one's name, label and where it sends the
     * user to sign in.
     *
     * @return list<array{name: string, label: string, url: string}>
     */
    protected function providers(): array
    {
        $factor = $this->keyring->hasFactor(SingleSignOn::KEY) ? $this->keyring->factor(SingleSignOn::KEY) : null;

        return $factor instanceof SingleSignOn ? $factor->providers() : [];
    }

    /**
     * Options for a usernameless sign in, e.g. GET /login/passkey/options.
     * Under "options", as a challenge and an enrollment send theirs, which is
     * also where Laravel's passkeys client reads them.
     */
    public function options(Request $request, string $factor): JsonResponse
    {
        $factor = $this->keyring->factor($factor);

        abort_unless($factor instanceof DiscoverableFactor && $factor->startsLogin(), 404);

        // Prevent Laravel's StartSession::storeCurrentUrl() from recording this
        // JSON options endpoint as _previous.url when called via plain fetch().
        if (! $request->ajax()) {
            $request->headers->set('X-Requested-With', 'XMLHttpRequest');
        }

        return new JsonResponse(['options' => $factor->loginOptions($request)]);
    }

    /**
     * Start a login with a primary factor (the password by default).
     */
    public function store(Request $request, string $factor = Password::KEY): mixed
    {
        return $this->keyring->attempt($request, $factor);
    }

    public function destroy(Request $request, SignIn $signIn, Sessions $sessions): mixed
    {
        if ($user = $sessions->because(SessionEndReason::LoggedOut, fn () => $signIn->out($request))) {
            LoggedOut::dispatch($user);
        }

        return $this->keyring->response(LogoutResponse::class)->toResponse($request);
    }
}
