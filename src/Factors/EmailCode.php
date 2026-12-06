<?php

declare(strict_types=1);

namespace Keyring\Factors;

use Illuminate\Auth\Events\Verified;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Notification;
use InvalidArgumentException;
use Keyring\Changes\EmailChanges;
use Keyring\Contracts\PrimaryFactor;
use Keyring\Enrollment\Enrollment;
use Keyring\Enums\Category;
use Keyring\Enums\Purpose;
use Keyring\Enums\SessionEndReason;
use Keyring\Facades\Keyring;
use Keyring\Login\Attempt;
use Keyring\Login\AttemptStore;
use Keyring\Login\EmailSignIns;
use Keyring\Login\Verification;
use Keyring\Models\Authenticator;
use Keyring\Sessions\Sessions;
use Keyring\Support\Duration;
use Keyring\Support\Input;
use Keyring\Support\MailText;
use Keyring\Support\RowLock;
use Keyring\Support\Url;

use function Illuminate\Support\defer;

/**
 * A code emailed to the user's current address. Opt-in only: whoever controls
 * the inbox can reset the password too, so for a user with nothing else
 * beside their password, the inbox is the whole account. Register
 * EmailCode::asExtraStep() to accept that.
 *
 * NIST SP 800-63B-4 doesn't take email as an authenticator at any level
 * (Sec. 3.1.3.1), so a code is a step at sign in and never a factor: it
 * doesn't raise the session's assurance level, and an account whose only
 * other step it is hasn't got a second factor.
 *
 * withLink() adds a button to the sign-in email that does what typing the
 * code does: the link carries the code, sealed. It finishes the sign in only
 * in the browser holding it, and anywhere else neither finishes it nor shows
 * the code, so a mail scanner opening it changes and learns nothing, and
 * nobody can approve someone else's sign in from their inbox. It proves no more than the code.
 *
 * EmailCode::asSignIn() makes it a way to sign in instead: anyone with an
 * address asks for a code there and types it, with no password. NIST still
 * doesn't take email as an authenticator, so it's still never a factor:
 * alone it's AAL1, standing in for the password the inbox could reset, and
 * beside a second factor only that factor counts (Verification::$signsIn).
 * A policy can still ask for a second factor after it. Every user has one,
 * without adding it, and it isn't a step beside the password any more.
 */
class EmailCode extends CodeFactor implements PrimaryFactor
{
    public const string KEY = 'email-code';

    /** Marks a sealed link, so nothing else Keyring encrypts can pass for one. */
    protected const string LINK = 'keyring-sign-in-link';

    /** Whether a sign-in email also carries a link that finishes the sign in. */
    protected bool $link = false;

    /** Whether a code sent to the address signs in (asSignIn()), rather than being a step after the password. */
    protected bool $signIn = false;

    final public function __construct(bool $acceptRisk = false, ?int $length = null, ?string $expireAfter = null, ?int $maxGuesses = null)
    {
        if (! $acceptRisk) {
            throw new InvalidArgumentException(
                'Email codes are not a second factor: whoever controls the inbox can also reset the password. '
                .'Register EmailCode::asExtraStep() to ask for them at sign in anyway.',
            );
        }

        $this->length = $length ?? $this->length;
        $this->ttl = $expireAfter === null ? $this->ttl : Duration::seconds($expireAfter);
        $this->maxGuesses = $maxGuesses ?? $this->maxGuesses;

        // Here as well as when it's registered, so the line that asked for
        // a code too short or too long-lived is the one that fails.
        $this->ensureCodesAreSafe();
    }

    /**
     * Accept email codes as a second step at sign in, knowing a password and
     * a code is still AAL1.
     * Eight digits, good for ten minutes and five wrong guesses, unless you
     * say otherwise: EmailCode::asExtraStep(length: 6, expireAfter: '5m').
     * Six digits is the fewest and ten minutes the longest Keyring allows.
     */
    public static function asExtraStep(?int $length = null, ?string $expireAfter = null, ?int $maxGuesses = null): static
    {
        return new static(true, $length, $expireAfter, $maxGuesses);
    }

    /**
     * Accept a code emailed to the account's address as a way to sign in,
     * knowing NIST doesn't take email as an authenticator: AAL1 alone, and
     * never a factor beside another. Every user can, at
     * POST /login/email-code/send and POST /login/email-code, and confirm a
     * step-up with one. The same limits as asExtraStep().
     */
    public static function asSignIn(?int $length = null, ?string $expireAfter = null, ?int $maxGuesses = null): static
    {
        return clone (new static(true, $length, $expireAfter, $maxGuesses), ['signIn' => true]);
    }

    /**
     * Whether a code sent to the address signs in (asSignIn()).
     */
    public function signsIn(): bool
    {
        return $this->signIn;
    }

    public function startsLogin(): bool
    {
        return $this->signIn;
    }

    public function answersChallenges(): bool
    {
        return true;
    }

    /**
     * Nothing to type: the sign in this browser asked a code for
     * (EmailSignIns) says who it's for.
     */
    public function identificationRules(): array
    {
        return [];
    }

    /**
     * Whoever this browser asked a code for, if the address has an account
     * that may still sign in this way. Nobody, the same way, for one
     * without, so how the code's answer goes is all that's left to tell.
     */
    public function identify(Request $request): ?Authenticator
    {
        $signIns = app(EmailSignIns::class);
        $pending = $this->signIn ? $signIns->current() : null;
        $user = $pending === null ? null : $signIns->user($pending);

        // A guess at a code nobody was sent counts as a wrong one would, so
        // running out of guesses looks the same with an account or without.
        if ($pending !== null && $user === null) {
            $this->guessedFor($pending['id']);
        }

        if ($pending === null || $user === null) {
            return null;
        }

        $request->attributes->set(EmailSignIns::ATTRIBUTE, $pending['id']);

        return $this->signInAuthenticator($user);
    }

    /**
     * Every user's, while codes sign in: one the session's attempts can
     * find, with no ID, like the password's. A row stored for an extra step
     * before is left aside.
     */
    public function authenticators(Authenticatable&Model $user, Collection $stored): Collection
    {
        return $this->signIn ? new Collection([$this->signInAuthenticator($user)]) : parent::authenticators($user, $stored);
    }

    public function verify(Attempt $attempt, Authenticator $authenticator, Request $request): ?Verification
    {
        $pending = $request->attributes->get(EmailSignIns::ATTRIBUTE);

        if (! $this->signIn || ! is_string($pending) || $attempt->verifications !== []) {
            return parent::verify($attempt, $authenticator, $request);
        }

        // The first proof of a sign in: the code sent for what this browser
        // asked, counted against it alone.
        $owner = $this->attemptCodesById($pending);

        $sent = $this->codes()->current($owner);

        // With no code on record (it expired, or the store lost it), a
        // guess still counts, as it does for an address with no account.
        if ($sent === null) {
            $this->guessedFor($pending);

            return null;
        }

        ['valid' => $valid] = $this->check($owner, $sent, (string) Input::get($request, 'code'), Duration::seconds(config('keyring.pending_logins.keep_for')));

        if (! $valid) {
            return null;
        }

        // The code went to the address, so it's proven, as a reset proves
        // it, while the address is still the one it went to. That's judged
        // by the credentials kept when it was sent, not by the user loaded
        // since. Otherwise the guess counts, as one at a sign-in the account
        // can't use does, and the sign-in carries on as after a wrong code.
        $signIn = app(EmailSignIns::class)->current();
        $sentTo = $signIn !== null && hash_equals($signIn['id'], $pending) ? $signIn['credentials'] : null;

        if (! $this->claimAddress($authenticator->user(), $sentTo)) {
            $this->guessedFor($pending);

            return null;
        }

        app(EmailSignIns::class)->forget();

        return $this->verified($authenticator);
    }

    /**
     * Whether the code just typed still signs the user in: true while their
     * address, and their password, are the ones they had when it was sent
     * ($sentTo, the credentials the sign-in kept then, or null when it kept
     * none, which refuses it). An address changed since, by a
     * confirmed email change say, went to someone else, so the code proves
     * nothing about it now. Likewise for an account deleted, or soft
     * deleted, since.
     *
     * An unverified address is marked verified by it, and whoever registered
     * it has their sessions ended now it's the owner's. False, leaving it
     * unverified, when a way in was stored since it was looked up: whoever
     * registered the address and is still signed in could have saved a
     * password or a passkey in between, and it would outlive the
     * verification.
     *
     * Checked, signed out and verified under the user's row, the lock
     * saving a sign-in method and confirming an email change take, so one
     * waits for the other, and a method saved after this finds its session
     * ended. The sessions end before the address is marked, so a failure
     * part way leaves it unverified. An email change waiting for
     * confirmation (whoever registered the address may have asked for it)
     * is cancelled outside the row, which confirming or undoing one takes
     * after the change's own: before, once the account has been checked
     * again, and after, for one asked for in between.
     */
    protected function claimAddress(Authenticatable&Model $user, #[\SensitiveParameter] ?string $sentTo): bool
    {
        $sessions = app(Sessions::class);
        $emailChanges = app(EmailChanges::class);
        $stillSentTo = fn (?Model $fresh): bool => $sentTo !== null
            && $fresh instanceof Authenticatable
            && (! method_exists($fresh, 'trashed') || ! $fresh->trashed())
            && hash_equals($sentTo, AttemptStore::credentialsOf($fresh));
        $unverified = fn (?Model $fresh): bool => $fresh instanceof MustVerifyEmail && ! $fresh->hasVerifiedEmail();

        $before = $user->newQueryWithoutScopes()->whereKey($user->getKey())->first();

        if ($before instanceof Authenticatable && $unverified($before) && $stillSentTo($before) && Keyring::allowsSignIn($before, provesAddress: true)) {
            $emailChanges->cancel($user);
        }

        $marked = false;

        $allowed = RowLock::hold($user, function (?Model $fresh) use ($user, $sessions, $stillSentTo, $unverified, &$marked): bool {
            if ($fresh === null || ! $stillSentTo($fresh)) {
                return false;
            }

            // Verified, or verified meanwhile: the user signing in is as
            // it's stored.
            if (! $unverified($fresh)) {
                $user->setRawAttributes($fresh->getAttributes(), sync: true);

                return true;
            }

            if (! $user instanceof MustVerifyEmail || ! Keyring::allowsSignIn($fresh, provesAddress: true)) {
                return false;
            }

            $sessions->because(SessionEndReason::Revoked, fn () => $sessions->signOutEverywhereButEmailChanges($user));

            return $marked = $user->markEmailAsVerified();
        });

        // Out here, once the lock's transaction is over, so a listener
        // doesn't run inside it.
        if ($marked && $user instanceof MustVerifyEmail) {
            $emailChanges->cancel($user);

            event(new Verified($user));
        }

        return $allowed;
    }

    /**
     * Nothing to add while codes sign in: every user has one already.
     */
    public function beginEnrollment(Authenticatable&Model $user, Request $request): Enrollment
    {
        abort_if($this->signIn, 404);

        return parent::beginEnrollment($user, $request);
    }

    public function confirmEnrollment(Authenticatable&Model $user, Enrollment $enrollment, Request $request): ?Authenticator
    {
        abort_if($this->signIn, 404);

        return parent::confirmEnrollment($user, $enrollment, $request);
    }

    /**
     * Count a wrong guess at a sign in this browser asked a code for, for an
     * address with no account, as one with an account counts it.
     */
    public function guessedFor(string $pending): int
    {
        return $this->codes()->guessed($this->attemptCodesById($pending), Duration::seconds(config('keyring.pending_logins.keep_for')));
    }

    /**
     * The wrong guesses at the code for a sign in this browser asked for.
     */
    public function guessesFor(string $pending): int
    {
        return $this->codes()->guesses($this->attemptCodesById($pending));
    }

    public function ttl(): int
    {
        return $this->ttl;
    }

    public function maxGuesses(): int
    {
        return $this->maxGuesses;
    }

    public function length(): int
    {
        return $this->length;
    }

    /**
     * Make and send a code for a sign in this browser asked for, after the
     * response, and return when it stops working. Nothing is made for an
     * address without an account, but the time it would have stopped is
     * returned all the same.
     */
    public function sendForSignIn(string $pending, int $attemptExpiresAt, (Authenticatable&Model)|null $user): int
    {
        $expiresAt = now()->addSeconds($this->ttl)->getTimestamp();

        if ($user === null) {
            return $expiresAt;
        }

        $code = $this->generate();

        $this->codes()->replace($this->attemptCodesById($pending), [...$this->issue($code, ''), 'expires_at' => $expiresAt]);

        $url = $this->link ? $this->sealedLink($pending, $code, $attemptExpiresAt) : null;

        defer(fn () => $this->notify($user, $code, url: $url, signingIn: true));

        return $expiresAt;
    }

    /**
     * Put a button beside the code in the sign-in email. Pressed in the
     * browser that's signing in, it does what typing the code would. Opened
     * anywhere else, it asks for the code from the email to be typed where
     * the sign in started. Step-up and enrollment emails carry the code
     * alone.
     */
    #[\NoDiscard]
    public function withLink(bool $link = true): static
    {
        return clone ($this, ['link' => $link]);
    }

    public function sendsLinks(): bool
    {
        return $this->link;
    }

    /**
     * What a sign-in link holds, or null for one Keyring didn't seal. Its
     * code is null once the link can't sign in: the code was used (typed or
     * through the link), replaced, ran out of guesses or expired, or the
     * sign in did.
     *
     * @return array{attempt: string, code: ?string, expiresAt: ?int}|null
     */
    public function openLink(#[\SensitiveParameter] string $token): ?array
    {
        try {
            $sealed = json_decode(Crypt::decryptString($token), true);
        } catch (DecryptException) {
            return null;
        }

        if (! is_array($sealed) || ($sealed[0] ?? null) !== self::LINK) {
            return null;
        }

        [$attempt, $code, $attemptExpiresAt] = [$sealed[1] ?? null, $sealed[2] ?? null, $sealed[3] ?? null];

        if (! is_string($attempt) || ! is_string($code) || ! is_int($attemptExpiresAt)) {
            return null;
        }

        $sent = $this->codes()->current($this->attemptCodesById($attempt));
        $works = $sent !== null && $attemptExpiresAt >= now()->getTimestamp() && hash_equals($sent['hash'], $this->hash($code));

        return [
            'attempt' => $attempt,
            'code' => $works ? $code : null,
            'expiresAt' => $works ? min($sent['expires_at'], $attemptExpiresAt) : null,
        ];
    }

    public function key(): string
    {
        return self::KEY;
    }

    /**
     * Proof that the inbox can be read, not of something the user has, and
     * never a factor, whether it's a step after the password or signs in
     * (when its verification signs in, Verification::$signsIn).
     */
    public function categories(Authenticator $authenticator): array
    {
        return [Category::Address];
    }

    public function present(Authenticator $authenticator): array
    {
        return [...parent::present($authenticator), 'hint' => MailText::maskAddress((string) $authenticator->user()->getAttribute(Keyring::email()))];
    }

    /**
     * Every copy would go to the same address, so one is enough.
     */
    public function multiple(): bool
    {
        return false;
    }

    /**
     * A sign-in email with a link goes out here, as deliver() doesn't get the
     * attempt the link is for. Everything else goes through deliver().
     */
    protected function deliverFor(Attempt $attempt, Authenticator $authenticator, #[\SensitiveParameter] string $code): void
    {
        if (! $this->link || $attempt->purpose !== Purpose::Login) {
            parent::deliverFor($attempt, $authenticator, $code);

            return;
        }

        $this->notify($attempt->user(), $code, url: $this->linkFor($attempt, $code));
    }

    protected function deliver(Authenticatable&Model $user, Authenticator $authenticator, #[\SensitiveParameter] string $code): void
    {
        // An authenticator that isn't saved yet means this code confirms enrollment.
        $this->notify($user, $code, enrolling: ! $authenticator->exists);
    }

    protected function notify(Authenticatable&Model $user, #[\SensitiveParameter] string $code, bool $enrolling = false, #[\SensitiveParameter] ?string $url = null, bool $signingIn = false): void
    {
        Notification::send($user, Keyring::requiredNotification('verification_code', [
            'code' => $code,
            'minutes' => intdiv($this->ttl, 60),
            'enrolling' => $enrolling,
            // Only when there's one, so a notification of the app's own
            // with a $url of its own meaning isn't handed null.
            ...($url === null ? [] : ['url' => $url]),
            ...($signingIn ? ['signingIn' => true] : []),
            // Only for one with no password, so an app's own notification
            // without the argument isn't handed it for everyone.
            ...(Keyring::hasPassword($user) ? [] : ['withoutPassword' => true]),
        ]));
    }

    /**
     * The code, sealed with APP_KEY to the attempt it was sent for, in a link
     * to the page that opens it. Nothing about it is kept on the server: the
     * code's own record says whether it still works.
     */
    protected function linkFor(Attempt $attempt, #[\SensitiveParameter] string $code): string
    {
        return $this->sealedLink($attempt->id, $code, $attempt->expiresAt);
    }

    protected function sealedLink(string $attempt, #[\SensitiveParameter] string $code, int $expiresAt): string
    {
        return Url::route('keyring.login.link', [
            'token' => Crypt::encryptString(json_encode([self::LINK, $attempt, $code, $expiresAt], JSON_THROW_ON_ERROR)),
        ]);
    }

    /**
     * The address's code, as every user has it while codes sign in.
     */
    protected function signInAuthenticator(Authenticatable&Model $user): Authenticator
    {
        return Authenticator::virtual($this, $user, $this->defaultName($user));
    }

    protected function defaultName(Authenticatable&Model $user): string
    {
        return __('Email');
    }
}
