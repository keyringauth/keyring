<?php

declare(strict_types=1);

namespace Keyring\Exceptions;

use Illuminate\Database\QueryException;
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
     * The password holds table has no password or lifted_at column, so no
     * hold can be looked up, placed or lifted.
     */
    public static function passwordHolds(Throwable $previous): self
    {
        return new self('The [keyring_password_holds] table has no password or lifted_at column, so no password hold can be looked up, placed, lifted or pruned, and signed-in requests, password changes and resets fail. Publish and run the migration that adds them (*_add_password_to_keyring_password_holds_table.php): php artisan keyring:install, then php artisan migrate.', 0, $previous);
    }

    /**
     * Whether the query failed for a missing column, one of $columns.
     *
     * @param  list<string>  $columns
     */
    public static function lostColumns(QueryException $e, array $columns): bool
    {
        $message = (string) $e->getPrevious()?->getMessage();
        $undefined = in_array($e->errorInfo[0] ?? null, ['42S22', '42703'], true)
            || str_contains($message, 'no such column')
            || str_contains($message, 'has no column named');

        // The column on its own, not inside another name, such as the
        // table keyring_password_holds for password.
        return $undefined && array_any($columns, fn (string $column) => preg_match('/(?<![A-Za-z0-9_])'.preg_quote($column, '/').'(?![A-Za-z0-9_])/', $message) === 1);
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
