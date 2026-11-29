<?php

declare(strict_types=1);

namespace Keyring\Exceptions;

use RuntimeException;
use Throwable;

/**
 * A table Keyring writes to is missing a column one of its migrations adds.
 * The database's own failure is the previous exception.
 */
class MissingMigration extends RuntimeException
{
    /**
     * The sessions table has no origin column (0.3), so no session can move
     * to a new registry record.
     */
    public static function origin(string $table, Throwable $previous): self
    {
        return new self(sprintf(
            'The [%s] table has no origin column, so no session can move to a new registry record, as a step-up, a password change, signing out the other sessions, an applied email change, a new sign-in method, "remember me" and a risk response each do. Publish and run the migration Keyring 0.3 added: php artisan keyring:install, then php artisan migrate.',
            $table,
        ), 0, $previous);
    }

    /**
     * The sessions table has none of the columns an impersonated session's
     * record keeps who is impersonating in, so none can start.
     *
     * @param  list<string>  $columns
     */
    public static function impersonation(string $table, array $columns): self
    {
        return new self(sprintf(
            'The [%s] table is missing the columns Keyring keeps an impersonation in (%s). Publish and run Keyring\'s migrations: php artisan keyring:install, then php artisan migrate.',
            $table,
            implode(', ', $columns),
        ));
    }
}
