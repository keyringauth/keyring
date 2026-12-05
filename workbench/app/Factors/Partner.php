<?php

declare(strict_types=1);

namespace Workbench\App\Factors;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;
use Keyring\Contracts\PrimaryFactor;
use Keyring\Enums\Category;
use Keyring\Factors\Factor;
use Keyring\Login\Attempt;
use Keyring\Login\Verification;
use Keyring\Models\Authenticator;
use Keyring\Support\Input;
use Workbench\App\Models\User;

/**
 * The contract app's own primary factor, `partner`: signs in whoever a
 * partner's one-time token names, as a partner service's callback would.
 * The partner-token test hook issues the tokens. Its proof is who identify()
 * found, so it only ever starts a sign in. contract/README.md is its spec,
 * which the Rust contract app's `partner.rs` follows.
 */
class Partner extends Factor implements PrimaryFactor
{
    public const string KEY = 'partner';

    public function key(): string
    {
        return self::KEY;
    }

    public function categories(Authenticator $authenticator): array
    {
        return [Category::Knowledge];
    }

    public function startsLogin(): bool
    {
        return true;
    }

    public function answersChallenges(): bool
    {
        return false;
    }

    public function identificationRules(): array
    {
        return ['token' => ['required', 'string', 'max:255']];
    }

    /**
     * The token names nobody but the identification rules' field.
     */
    public function rules(): array
    {
        return [];
    }

    /**
     * Whoever the token names, once: it's spent as it's read.
     */
    public function identify(Request $request): ?Authenticator
    {
        $id = Cache::pull(self::cacheKey(Input::text($request, 'token')));
        $user = is_int($id) ? User::query()->find($id) : null;

        return $user instanceof User ? Authenticator::virtual($this, $user, 'Partner') : null;
    }

    public function verify(Attempt $attempt, Authenticator $authenticator, Request $request): ?Verification
    {
        return $this->verified($authenticator);
    }

    /**
     * A token naming the user, good for ten minutes and one sign in.
     */
    public static function issue(User $user): string
    {
        $token = Str::random(40);

        Cache::put(self::cacheKey($token), (int) $user->getKey(), 600);

        return $token;
    }

    protected static function cacheKey(string $token): string
    {
        return 'contract:partner:'.$token;
    }
}
