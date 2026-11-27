<?php

declare(strict_types=1);

namespace Keyring\Http\Middleware;

use Illuminate\Session\Middleware\StartSession as BaseStartSession;
use Keyring\Concerns\SkipsReplacedSessions;

/**
 * Laravel's session middleware, except that a request doesn't save a
 * session another request replaced after it was sent, or send its cookies
 * (SkipsReplacedSessions).
 *
 * Keyring binds it in place of Laravel's StartSession, so every route that
 * starts the session gets it: the "web" group, Sanctum's stateful API, and
 * any package that lists StartSession. Everything else is Laravel's own:
 * the session lock, garbage collection, how the session starts and the
 * cookie it sends.
 *
 * To change how the session starts, extend this class rather than
 * Laravel's, and bind it as Laravel's StartSession, or use the trait in a
 * subclass of your own. Keyring leaves any other subclass of Laravel's
 * alone, and logs a warning that it does.
 */
class StartSession extends BaseStartSession
{
    use SkipsReplacedSessions;
}
