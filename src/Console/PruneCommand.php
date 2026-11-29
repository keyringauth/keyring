<?php

declare(strict_types=1);

namespace Keyring\Console;

use Illuminate\Console\Attributes\Description;
use Illuminate\Console\Attributes\Signature;
use Illuminate\Console\Command;
use Keyring\Contracts\SessionRegistry;
use Keyring\Facades\Keyring;
use Keyring\Models\PasswordHold;
use Keyring\Models\SignInChange;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'keyring:prune')]
#[Signature('keyring:prune')]
#[Description('Forget old devices, email changes, security events, sign-in changes, lifted password holds and ended sessions')]
class PruneCommand extends Command
{
    public function handle(SessionRegistry $sessions): int
    {
        $this->call('model:prune', ['--model' => [Keyring::deviceModel(), Keyring::pendingChangeModel(), Keyring::securityEventModel(), SignInChange::class]]);

        $this->components->info("Pruned {$sessions->prune()} ended sessions.");

        // Last, so a missing migration for its columns (MissingMigration)
        // leaves everything before it pruned.
        $this->call('model:prune', ['--model' => [PasswordHold::class]]);

        return self::SUCCESS;
    }
}
