<?php

declare(strict_types=1);

namespace Keyring\Factors;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Notification;
use InvalidArgumentException;
use Keyring\Enums\Category;
use Keyring\Enums\Purpose;
use Keyring\Facades\Keyring;
use Keyring\Login\Attempt;
use Keyring\Models\Authenticator;
use Keyring\Support\Duration;
use Keyring\Support\MailText;
use Keyring\Support\Url;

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
 */
class EmailCode extends CodeFactor
{
    public const string KEY = 'email-code';

    /** Marks a sealed link, so nothing else Keyring encrypts can pass for one. */
    protected const string LINK = 'keyring-sign-in-link';

    /** Whether a sign-in email also carries a link that finishes the sign in. */
    protected bool $link = false;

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
     * Proof that the inbox can be read, not of something the user has.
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

    protected function notify(Authenticatable&Model $user, #[\SensitiveParameter] string $code, bool $enrolling = false, #[\SensitiveParameter] ?string $url = null): void
    {
        Notification::send($user, Keyring::requiredNotification('verification_code', [
            'code' => $code,
            'minutes' => intdiv($this->ttl, 60),
            'enrolling' => $enrolling,
            // Only when there's one, so a notification of the app's own
            // with a $url of its own meaning isn't handed null.
            ...($url === null ? [] : ['url' => $url]),
        ]));
    }

    /**
     * The code, sealed with APP_KEY to the attempt it was sent for, in a link
     * to the page that opens it. Nothing about it is kept on the server: the
     * code's own record says whether it still works.
     */
    protected function linkFor(Attempt $attempt, #[\SensitiveParameter] string $code): string
    {
        return Url::route('keyring.login.link', [
            'token' => Crypt::encryptString(json_encode([self::LINK, $attempt->id, $code, $attempt->expiresAt], JSON_THROW_ON_ERROR)),
        ]);
    }

    protected function defaultName(Authenticatable&Model $user): string
    {
        return __('Email');
    }
}
