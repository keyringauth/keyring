<?php

declare(strict_types=1);

namespace Workbench\App\Risk;

use Keyring\Contracts\Signal;
use Keyring\Risk\Assessment;
use Keyring\Risk\Finding;

/**
 * One of Keyring's signals, run only for a request whose
 * X-Keyring-Test-Signals header names it. Every test shares the one app,
 * so a signal that ran everywhere would change what every other test sees.
 */
final readonly class OnlyWhenAsked implements Signal
{
    public const string HEADER = 'X-Keyring-Test-Signals';

    public function __construct(
        private string $name,
        private Signal $signal,
    ) {}

    public function assess(Assessment $assessment): ?Finding
    {
        $asked = array_map(trim(...), explode(',', (string) $assessment->request->headers->get(self::HEADER)));

        return in_array($this->name, $asked, true) ? $this->signal->assess($assessment) : null;
    }

    public function checkpoints(): array
    {
        return $this->signal->checkpoints();
    }
}
