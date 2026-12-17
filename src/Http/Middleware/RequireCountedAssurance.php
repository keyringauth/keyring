<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Keyring\Enums\Assurance;
use Keyring\Login\Requirement;
use Symfony\Component\HttpFoundation\Response;

/**
 * What keyring:aal2 is in impersonation.middleware: the level, reached with
 * what the account counts on (UserKeyring::counted()). A level elsewhere can
 * come from something new, such as an authenticator app that a copied
 * session added beside an account at an identity provider. That mustn't get
 * anyone into other accounts. An app that asks for one factor there asks
 * for that, and no more.
 *
 * @internal
 */
class RequireCountedAssurance extends RequireAssurance
{
    public function handle(Request $request, Closure $next, string $level = 'aal2', string ...$also): Response
    {
        $assurance = Assurance::fromName($level);
        [$counted, $modifiers] = $this->parse($also);

        return $this->stepUp->unlessReached($request, $assurance, Requirement::named($level, ...$modifiers), counted: $counted || $assurance->atLeast(Assurance::AAL2))
            ?? $next($request);
    }
}
