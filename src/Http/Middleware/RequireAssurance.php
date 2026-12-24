<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Keyring\Enums\Assurance;
use Keyring\Login\Requirement;
use Keyring\Login\StepUp;
use Symfony\Component\HttpFoundation\Response;

/**
 * Requires the session to have reached an assurance level, e.g. keyring:aal2.
 * Users who signed in with less are asked for whatever is missing. More can
 * be asked of the level by name: keyring:aal2,device-bound wants a key that
 * can't leave its device among what was proved, attested or not, and
 * keyring:aal2,counted requires the level to be reached with methods the
 * account counts on (UserKeyring::counted()), as impersonation does.
 */
class RequireAssurance
{
    public function __construct(
        protected StepUp $stepUp,
    ) {}

    public function handle(Request $request, Closure $next, string $level = 'aal2', string ...$also): Response
    {
        [$counted, $modifiers] = $this->parse($also);
        $requirement = Requirement::named($level, ...$modifiers);

        return $this->stepUp->unlessReached($request, Assurance::fromName($level), $requirement, counted: $counted)
            ?? $next($request);
    }

    /**
     * Separate "counted" from the modifiers Requirement::named() understands.
     *
     * @param  array<array-key, string>  $also
     * @return array{bool, list<string>}
     */
    protected function parse(array $also): array
    {
        $modifiers = array_values(array_filter($also, fn (string $name) => strtolower($name) !== 'counted'));

        return [count($modifiers) !== count($also), $modifiers];
    }
}
