<?php

declare(strict_types=1);

namespace Keyring\Pipeline;

use Keyring\Support\Duration;

/**
 * Failures under one username as it was typed, whether or not anyone has
 * it. A name nobody has has no account to count against, so this is kept in
 * the cache, and forgotten "remember_names_for" after the first failure it
 * counts. A sign in doesn't clear it: only a name with an account can have
 * one, so clearing it would show which names do.
 *
 * It's the count the sign-in form answers from. The account's own refuses
 * quietly, so a name with an account, a second name of that account and a
 * name with none are each told "too many attempts" after the same number of
 * their own failures, and by nothing else.
 *
 * The account's known browsers count under the name apart from everyone
 * else, in a key whose kind comes before the name: after it, a name typed
 * with the same ending would share their count.
 */
class NameLimit extends AccountLimit
{
    public static function of(int $maxAttempts, string $factor, string $name, bool $known = false): self
    {
        return new self($factor.($known ? '|consecutive-known|' : '|consecutive|').$name, $maxAttempts, Duration::seconds(config('keyring.limits.remember_names_for')));
    }
}
