<?php

declare(strict_types=1);

namespace Keyring\Risk\Signals;

use Keyring\Devices\UserAgent;
use Keyring\Facades\Keyring;
use Keyring\Risk\Assessment;
use Keyring\Risk\Checkpoint;
use Keyring\Risk\Finding;

/**
 * The same session suddenly comes from a different browser. A strong sign the
 * session cookie was stolen. IP changes alone are normal (mobile networks)
 * and don't count.
 */
class SessionFingerprintChanged extends Signal
{
    public function __construct(
        protected int $score = 60,
    ) {}

    public function assess(Assessment $assessment): ?Finding
    {
        $session = $assessment->session;

        if ($session === null || $session->userAgent === null) {
            return null;
        }

        // Like with like: the session keeps its user agent trimmed, so the
        // request's is trimmed the same way. Otherwise a long one whose end
        // names another browser would count as a change while being stored
        // as the same browser.
        $before = Keyring::describeDevice($session->userAgent);
        $now = Keyring::describeDevice(UserAgent::from($assessment->request));

        return $before !== null && $before !== $now
            ? new Finding('session_fingerprint_changed', $this->score, "The session moved from {$before} to ".($now ?? 'an unknown browser').'.')
            : null;
    }

    public function checkpoints(): array
    {
        return [Checkpoint::Request];
    }
}
