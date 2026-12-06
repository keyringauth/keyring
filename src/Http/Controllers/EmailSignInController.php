<?php

declare(strict_types=1);

namespace Keyring\Http\Controllers;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Timebox;
use Keyring\Contracts\Responses\StatusResponse;
use Keyring\Enums\Purpose;
use Keyring\Enums\RefusalReason;
use Keyring\Factors\EmailCode;
use Keyring\Http\Controllers\Concerns\RespondsWithStatus;
use Keyring\Http\Responses\ChoosesFormat;
use Keyring\KeyringManager;
use Keyring\Login\AttemptStore;
use Keyring\Login\EmailSignIns;
use Keyring\Login\OutOfGuesses;
use Keyring\Pipeline\Context;
use Keyring\Pipeline\Verifier;
use Keyring\Support\Duration;
use Keyring\Support\Input;
use Keyring\Support\Throttle;
use Symfony\Component\HttpFoundation\Response;

/**
 * Signing in with a code emailed to the address (EmailCode::asSignIn()).
 *
 * Asking for a code answers the same, in the same time, whether or not the
 * address has an account, and the session keeps a sign-in either way
 * (EmailSignIns), so nothing the browser sees tells them apart. Only an
 * account that may sign in is sent a code. Typing it goes through the
 * pipeline as any first proof of a sign in does, and a wrong one, or one
 * for an address without an account, gets the same answer, counted the
 * same way, so running out of guesses looks the same too.
 */
class EmailSignInController
{
    use ChoosesFormat, RespondsWithStatus;

    // Asked of the app handling the request each time, as the challenge
    // controller does: these hold the session they were made for.
    protected EmailSignIns $signIns { get => app(EmailSignIns::class); }

    protected Verifier $verifier { get => app(Verifier::class); }

    public function __construct(
        protected KeyringManager $keyring,
        protected Throttle $throttle,
    ) {}

    public function send(Request $request): StatusResponse
    {
        $field = $this->keyring->username();

        Input::validate($request, [$field => ['required', 'string', 'max:255']]);

        $factor = $this->factor();
        $address = $this->keyring->normalizeUsername(Input::text($request, $field));

        app(Timebox::class)->call(function () use ($request, $factor, $address) {
            $user = $this->keyring->findUser($request);
            $user = $user !== null && $this->maySignIn($user) ? $user : null;

            if ($this->throttle->sendingSignIn($factor->key(), $address, $user, $request)) {
                $user = null;
            }

            // A sign-in out of guesses is over: asking again starts a new
            // one, with or without an account, so the code sent can be
            // used. The address's own caps on codes and guesses still hold.
            $current = $this->signIns->current();

            if ($current !== null && $factor->guessesFor($current['id']) >= $factor->maxGuesses()) {
                $this->signIns->forget();
            }

            $expiresAt = now()->addSeconds($factor->ttl())->getTimestamp();
            $pending = $this->signIns->start($address, $user, $expiresAt);

            $factor->sendForSignIn($pending['id'], $pending['expires_at'], $user);
        }, Duration::milliseconds(config('keyring.timebox')) * 1000);

        return $this->status('code-sent');
    }

    public function store(Request $request): Response
    {
        $factor = $this->factor();

        // The code is checked for shape first, so a request without one is
        // refused the same with a sign-in or without, and never counted as
        // a guess.
        Input::validate($request, $factor->rules());

        $pending = $this->signIns->current();

        if ($pending === null) {
            return $this->startAgain($request, __('keyring::keyring.expired'), RefusalReason::Expired);
        }

        // Out of guesses, with an account or without: only asking again,
        // for a new sign in, goes on from here.
        if ($factor->guessesFor($pending['id']) >= $factor->maxGuesses()) {
            return $this->outOfGuesses($request);
        }

        // The address, and its account, have a cap of their own across
        // sign-ins and browsers. Counted in the timebox the code is checked
        // in: with an account it costs more (the account is looked up, its
        // browsers checked, and its own count kept), and that mustn't show.
        try {
            return $this->verifier->respond(new Context($request, Purpose::Login, $factor), function () use ($factor, $pending, $request) {
                if ($this->throttle->guessingSignIn($factor->key(), $pending['address'], $this->signIns->user($pending), $factor->maxGuesses(), $request)) {
                    throw new OutOfGuesses;
                }

                app(AttemptStore::class)->forget(Purpose::Login);
            });
        } catch (OutOfGuesses) {
            return $this->outOfGuesses($request);
        }
    }

    /**
     * Forget the sign in and send the browser back to ask again, as one
     * that ran out of guesses.
     */
    protected function outOfGuesses(Request $request): Response
    {
        $this->signIns->forget();

        return $this->startAgain($request, __('keyring::keyring.too_many_codes'), RefusalReason::TooManyCodes);
    }

    /**
     * Whether a code may be sent to this account to sign in: it belongs to
     * the guard, the app lets it sign in, and an unverified one has no
     * other way in stored (KeyringManager::allowsSignIn()).
     */
    protected function maySignIn(Authenticatable&Model $user): bool
    {
        return $this->keyring->belongsToGuard($user) && $this->keyring->allowsSignIn($user, provesAddress: true);
    }

    /**
     * Back to the login page with the reason on the username field, as a
     * sign in that ran out is sent back.
     */
    protected function startAgain(Request $request, string $message, RefusalReason $reason): Response
    {
        $field = $this->keyring->username();

        if (! $this->wantsJson($request)) {
            return to_route('login')->withErrors([$field => $message]);
        }

        return new JsonResponse([
            'message' => $message,
            'errors' => [$field => [$message]],
            'page' => 'login',
            'redirect' => route('login'),
            'reason' => $reason->value,
        ], 422);
    }

    protected function factor(): EmailCode
    {
        $factor = $this->keyring->factor(EmailCode::KEY);
        assert($factor instanceof EmailCode); // RequireEmailSignIn let the request in

        return $factor;
    }
}
