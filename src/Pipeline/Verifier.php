<?php

declare(strict_types=1);

namespace Keyring\Pipeline;

use Closure;
use Illuminate\Contracts\Container\Container;
use Illuminate\Pipeline\Pipeline;
use Keyring\Contracts\Responses\AuthenticatedResponse;
use Keyring\Contracts\Responses\ChallengeResponse;
use Keyring\Contracts\Responses\FailedResponse;
use Keyring\Contracts\Responses\LockoutResponse;
use Keyring\Events\Attempting;
use Keyring\KeyringManager;
use Keyring\Login\KeptOut;
use Keyring\Support\Refusal;
use Symfony\Component\HttpFoundation\Response;

/**
 * Sends a verification through the pipeline, inside a timebox so every
 * refusal takes the same time: a wrong proof, an unknown user, a right
 * proof a later step turns down, or one a rate limit refuses.
 */
class Verifier
{
    public function __construct(
        protected Container $container,
        protected KeyringManager $keyring,
    ) {}

    /**
     * Send it through the steps. $first runs before them, inside the same
     * timebox, for a caller's own checks that cost more with an account
     * than without: one that throws takes the timebox all the same.
     *
     * @param  (Closure(): void)|null  $first
     */
    public function verify(Context $context, ?Closure $first = null): Context
    {
        Attempting::dispatch($context->request, $context->factor->key(), $context->purpose);

        // Around every step, not just the one that checks the proof: what
        // the rate limits read and write, and what listeners do with a
        // failure, differ with whether the account exists and is locked.
        return Refusal::timed(function () use ($context, $first) {
            if ($first !== null) {
                $first();
            }

            $context = new Pipeline($this->container)
                ->send($context)
                ->through($this->keyring->steps())
                ->thenReturn();

            return [$context, in_array($context->outcome, [Outcome::Challenge, Outcome::Complete], true)];
        });
    }

    /**
     * Verify, and answer with the response for how it went: signed in,
     * another factor needed, locked out or failed. $first is verify()'s.
     *
     * @param  (Closure(): void)|null  $first
     */
    public function respond(Context $context, ?Closure $first = null): Response
    {
        try {
            $context = $this->verify($context, $first);
        } catch (KeptOut) {
            // Answered as a wrong proof is, through the same response, so
            // an app's own can't tell a right proof for an account it keeps
            // out from a wrong one. Nothing else is: thrown, it wasn't
            // counted as one.
            $context->keptOut = true;
            $context->fail();
        }

        $contract = match ($context->outcome) {
            Outcome::Complete => AuthenticatedResponse::class,
            Outcome::Challenge => ChallengeResponse::class,
            Outcome::LockedOut => LockoutResponse::class,
            default => FailedResponse::class,
        };

        return $this->keyring->response($contract, context: $context)->toResponse($context->request);
    }
}
