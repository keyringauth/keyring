<?php

declare(strict_types=1);

namespace Keyring\Models;

use Carbon\CarbonInterface;
use Closure;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\Table;
use Illuminate\Database\Eloquent\Attributes\Unguarded;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\MassPrunable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Keyring\Exceptions\MissingMigration;
use Keyring\Models\Concerns\BelongsToUser;

/**
 * A user who has to choose a new password before going on, because there's
 * reason to think the one they have is known to someone else. One per user.
 * It's in force until the password changes, and then kept, lifted, for
 * KEEP_LIFTED_FOR, so the password it was placed over still counts as the
 * same one if it's chosen again. Pruned after that.
 *
 * @property string $id
 * @property string|null $reason
 * @property string|null $password The hash of the password the hold was placed over.
 * @property CarbonInterface|null $lifted_at
 * @property CarbonInterface|null $created_at
 */
#[Table('keyring_password_holds')]
#[Unguarded]
#[Hidden('authenticatable_type', 'authenticatable_id', 'password')]
class PasswordHold extends Model
{
    use BelongsToUser, HasUlids;
    use MassPrunable {
        pruneAll as massPruneAll;
    }

    /** Days a lifted hold is kept, refusing the password it was placed over. */
    public const int KEEP_LIFTED_FOR = 365;

    protected function casts(): array
    {
        return [
            'lifted_at' => 'datetime',
        ];
    }

    /**
     * Run a query on the table, saying which migration to run when it
     * fails for want of the columns holds keep their password in. Inside a
     * caller's transaction it runs in a savepoint of its own: on PostgreSQL
     * a failed statement aborts the whole transaction, and whatever the
     * caller does next, once it has handled the failure, would be refused.
     *
     * @template TResult
     *
     * @param  Closure(): TResult  $query
     * @return TResult
     *
     * @throws MissingMigration
     */
    public static function migrated(Closure $query): mixed
    {
        $connection = static::query()->getConnection();

        try {
            return $connection->transactionLevel() > 0 ? $connection->transaction($query) : $query();
        } catch (QueryException $e) {
            throw MissingMigration::lostColumns($e, ['password', 'lifted_at']) ? MissingMigration::passwordHolds($e) : $e;
        }
    }

    public function pruneAll(int $chunkSize = 1000): int
    {
        return static::migrated(fn () => $this->massPruneAll($chunkSize));
    }

    /**
     * @return Builder<static>
     */
    public function prunable(): Builder
    {
        return static::query()->where($this->qualifyColumn('lifted_at'), '<', now()->subDays(static::KEEP_LIFTED_FOR));
    }
}
