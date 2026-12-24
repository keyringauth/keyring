<?php

declare(strict_types=1);

use Illuminate\Contracts\Process\ProcessResult;
use Illuminate\Database\Eloquent\Attributes\Table;
use Illuminate\Database\Eloquent\Attributes\WithoutIncrementing;
use Illuminate\Database\Eloquent\Attributes\WithoutTimestamps;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Process\FakeInvokedProcess;
use Illuminate\Process\InvokedProcess;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Sleep;
use Keyring\Facades\Keyring;
use Keyring\Factors\Factor;
use Keyring\Factors\Password;
use Keyring\Factors\RecoveryCodes;
use Keyring\Factors\Totp;
use Keyring\Factors\WebAuthn;

/**
 * The same factors in the test and in every worker, so both sides agree on
 * what each user can sign in with, and any a race needs as well.
 *
 * @param  class-string<Factor>  ...$more
 */
function useRaceFactors(string ...$more): void
{
    Keyring::factors([Password::class, WebAuthn::passkeys(), Totp::class, RecoveryCodes::class, ...$more]);
}

/**
 * A registered session's row, to hold its lock: the registry has no model
 * of its own.
 */
function sessionRow(string $id): Model
{
    return new #[Table(name: 'keyring_sessions', keyType: 'string')]
    #[WithoutIncrementing]
    #[WithoutTimestamps]
    class extends Model {}->newQuery()->findOrFail($id);
}

/**
 * How many results were exactly this value.
 *
 * @param  list<mixed>  $results
 */
function outcomes(array $results, mixed $value): int
{
    return count(array_filter($results, fn (mixed $result) => $result === $value));
}

/**
 * Race the operations against each other, deterministically: hold the row
 * lock the code under test should take, start every operation in its own
 * process, check each one is waiting for the lock rather than running ahead,
 * then let go and collect what each did.
 *
 * @param  Model|list<Model>  $locked  the row, or rows on one connection, to hold
 * @param  list<list<string|int>>  $operations  worker.php arguments
 * @param  (Closure(): void)|null  $meanwhile  work to finish, holding the lock, before letting go
 * @param  int|null  $waiting  how many of them should get as far as the lock, when the rest are turned away before it
 * @return list<mixed>
 */
function contend(Model|array $locked, array $operations, ?Closure $meanwhile = null, ?int $waiting = null): array
{
    $locked = is_array($locked) ? $locked : [$locked];
    $connection = $locked[0]->getConnection();
    $connection->beginTransaction();

    foreach ($locked as $model) {
        $model->newQuery()->lockForUpdate()->find($model->getKey());
    }

    $env = ['DB_CONNECTION' => $connection->getName(), 'DB_DATABASE' => $connection->getDatabaseName()];

    $workers = array_map(
        fn (array $arguments) => Process::env($env)->timeout(30)->start([PHP_BINARY, __DIR__.'/worker.php', ...array_map(strval(...), $arguments)]),
        $operations,
    );

    foreach ($workers as $worker) {
        $deadline = microtime(true) + 15;

        while (! str_contains($worker->output(), 'ready') && $worker->running() && microtime(true) < $deadline) {
            Sleep::usleep(50_000);
        }
    }

    // Long enough for an operation that ignores the lock to finish.
    Sleep::usleep(500_000);

    // Let go whatever happens: a failed expectation that kept the lock would
    // leave every later test waiting for the tables it holds.
    try {
        $running = fn () => count(array_filter($workers, fn (InvokedProcess|FakeInvokedProcess $worker) => $worker->running()));

        // Those turned away before the lock get time to finish. The rest can't.
        for ($deadline = microtime(true) + 15; $waiting !== null && $running() > $waiting && microtime(true) < $deadline;) {
            Sleep::usleep(50_000);
        }

        expect($running())->toBe($waiting ?? count($workers), 'An operation ran without waiting for the lock, or one that should have been turned away is waiting for it: '.implode('', array_map(
            fn (InvokedProcess|FakeInvokedProcess $worker) => $worker->output().$worker->errorOutput(),
            $workers,
        )));

        if ($meanwhile !== null) {
            $meanwhile();
        }
    } catch (Throwable $e) {
        $connection->rollBack();
        array_map(fn (InvokedProcess|FakeInvokedProcess $worker) => $worker->running() && $worker->signal(SIGKILL), $workers);

        throw $e;
    }

    $connection->commit();

    return array_map(function (InvokedProcess|FakeInvokedProcess $worker) {
        $result = $worker->wait();

        return workerResult($result);
    }, $workers);
}

/**
 * Run one operation to the end in a worker, as another request finishing
 * while a race holds its lock, and what it did.
 *
 * @param  list<string|int>  $arguments  worker.php arguments
 */
function work(array $arguments): mixed
{
    $connection = DB::connection();
    $result = Process::env(['DB_CONNECTION' => $connection->getName(), 'DB_DATABASE' => $connection->getDatabaseName()])
        ->timeout(30)
        ->run([PHP_BINARY, __DIR__.'/worker.php', ...array_map(strval(...), $arguments)]);

    return workerResult($result);
}

/**
 * What a worker printed it did. One that failed fails the test with what it
 * printed: an exception Laravel renders on the console can leave the
 * process exiting 0, with no result after "ready".
 */
function workerResult(ProcessResult $result): mixed
{
    $printed = json_decode(str($result->output())->afterLast('ready')->trim()->value(), true);

    expect($result->successful() && is_array($printed) && array_key_exists('result', $printed))
        ->toBeTrue($result->output().$result->errorOutput());

    return $printed['result'];
}
