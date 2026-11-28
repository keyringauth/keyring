<?php

declare(strict_types=1);

namespace Keyring\Events;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Queue\SerializesModels;
use Keyring\Sessions\RegisteredSession;
use Keyring\Sessions\Sessions;

/**
 * A change that moves the session to a new registry record (a step-up, a
 * password change, "sign out everywhere else", an applied email change, a
 * new sign-in method, or the app's own Sessions::rotate()) found that
 * another request holding the same session had moved the record on first.
 * Nothing says which is the owner's, so the session was ended for both. It
 * may be a stolen copy of the session cookie, or something harmless: a form
 * sent twice to a route of the app's own that doesn't take the session
 * lock, a request that held the lock past its expiry, or a rotation sent
 * alongside a risk step-up, which moves the record too. The record is the
 * one that was ended: wherever the session had got to by then.
 *
 * Registry IDs stay in this request, as they do everywhere else. Queued,
 * the event keeps the rest of the record without its registry IDs
 * (RegisteredSession::withoutIds()), and the handle stands in for them: the
 * same handle Sessions::handle() gives.
 */
class SessionContested
{
    use Dispatchable, SerializesModels {
        SerializesModels::__serialize as protected serializeModels;
    }

    /**
     * The session's handle, worked out from the full record when the event
     * is made, so a queued listener gets the same one.
     */
    public readonly string $handle;

    public function __construct(
        public readonly Authenticatable $user,
        #[\SensitiveParameter] public readonly RegisteredSession $session,
        ?string $handle = null,
    ) {
        $this->handle = $handle ?? app(Sessions::class)->handle($session);
    }

    /**
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        return [
            ...$this->serializeModels(),
            'session' => $this->session->withoutIds(),
        ];
    }
}
