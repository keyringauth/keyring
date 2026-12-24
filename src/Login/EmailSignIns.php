<?php

declare(strict_types=1);

namespace Keyring\Login;

use Illuminate\Container\Attributes\Scoped;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;
use Keyring\Enums\Purpose;
use Keyring\Facades\Keyring;
use Keyring\Support\Duration;
use Keyring\Support\EncryptedSession;

/**
 * A sign-in with a code emailed to the address (EmailCode::asSignIn()),
 * from the moment a code is asked for until it's typed: kept in the
 * session, one at a time.
 *
 * Asking for a code keeps one whether or not the address has an account,
 * the same way, so nothing the browser can see says which. Only a real one
 * has a user, and only for a real one is a code made and sent. Its ID is
 * where the code and its guesses are kept (as a pending sign in's ID is),
 * and asking again for the same address keeps it, so a new code doesn't
 * bring new guesses.
 */
#[Scoped]
class EmailSignIns
{
    public const string KEY = 'keyring.email_sign_in';

    /** How wide the user's ID is kept, as padded JSON: wider than any ID a users table holds. */
    protected const int USER_WIDTH = 64;

    /** Where the request that identified the pending sign-in keeps its ID, for the factor to check the code against. */
    public const string ATTRIBUTE = 'keyring.email_sign_in';

    public function __construct(
        protected EncryptedSession $session,
    ) {}

    /**
     * Keep a sign-in for the address, or carry on the one this session has
     * for it. A sign in of another kind under way is forgotten.
     *
     * @return array{id: string, user: string, guard: string, address: string, credentials: string, code_expires_at: int, expires_at: int}
     */
    public function start(string $address, (Authenticatable&Model)|null $user, int $codeExpiresAt): array
    {
        $current = $this->current();

        // The same shape and lengths with an account or without, so a
        // session the browser holds itself (the cookie driver) is no longer
        // for one than the other: the user's ID as padded JSON, and for an
        // address with no account, random credentials no account has.
        $pending = [
            'id' => $current !== null && hash_equals($current['address'], $address) ? $current['id'] : Str::random(40),
            'user' => str_pad(json_encode($user?->getAuthIdentifier(), JSON_THROW_ON_ERROR), self::USER_WIDTH),
            'guard' => (string) config('keyring.guard'),
            'address' => $address,
            'credentials' => $user === null ? bin2hex(random_bytes(32)) : AttemptStore::credentialsOf($user),
            'code_expires_at' => $codeExpiresAt,
            'expires_at' => Duration::fromNow(config('keyring.pending_logins.keep_for'))->getTimestamp(),
        ];

        app(AttemptStore::class)->forget(Purpose::Login);

        $this->session->put(self::KEY, $pending);

        return $pending;
    }

    /**
     * The sign-in this session is waiting on a code for, unless it expired
     * or began under another guard.
     *
     * @return array{id: string, user: string, guard: string, address: string, credentials: string, code_expires_at: int, expires_at: int}|null
     */
    public function current(): ?array
    {
        $pending = $this->session->get(self::KEY);

        if (! is_array($pending)
            || ! is_string($pending['id'] ?? null)
            || ! is_string($pending['address'] ?? null)
            || ! is_string($pending['user'] ?? null)
            || ! is_string($pending['credentials'] ?? null)
            || ! is_int($pending['expires_at'] ?? null)
            || ! is_int($pending['code_expires_at'] ?? null)
            || ($pending['guard'] ?? null) !== config('keyring.guard')
            || $pending['expires_at'] < now()->getTimestamp()) {
            if ($pending !== null) {
                $this->forget();
            }

            return null;
        }

        /** @var array{id: string, user: string, guard: string, address: string, credentials: string, code_expires_at: int, expires_at: int} $pending */
        return $pending;
    }

    /**
     * Who the sign-in is for: its user, while they still exist and their
     * password and address are the ones they had when the code was sent.
     * Null for an address with no account, and for one that changed since.
     *
     * @param  array{user: string, credentials: string, guard: string}  $pending
     */
    public function user(array $pending): (Authenticatable&Model)|null
    {
        $id = json_decode(trim($pending['user']), true);

        if (! is_int($id) && ! is_string($id)) {
            return null;
        }

        $user = Keyring::provider($pending['guard'])->retrieveById($id);

        return $user instanceof Model && hash_equals($pending['credentials'], AttemptStore::credentialsOf($user)) ? $user : null;
    }

    public function forget(): void
    {
        $this->session->forget(self::KEY);
    }
}
