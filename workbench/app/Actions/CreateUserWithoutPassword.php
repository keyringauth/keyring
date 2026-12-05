<?php

declare(strict_types=1);

namespace Workbench\App\Actions;

use Illuminate\Support\Facades\Validator;
use Keyring\Contracts\CreatesNewUsers;
use Keyring\Facades\Keyring;
use Workbench\App\Models\User;

/**
 * Registering in the contract app's passwordless mode: a name and an
 * address, and no password. The new user signs in with an emailed code.
 */
class CreateUserWithoutPassword implements CreatesNewUsers
{
    /**
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function validate(array $input): array
    {
        $input['email'] = is_string($input['email'] ?? null) ? Keyring::normalizeUsername($input['email']) : null;

        return Validator::make($input, [
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'string', 'email', 'max:255'],
        ])->validate();
    }

    /**
     * @param  array<string, mixed>  $input
     */
    public function create(array $input): User
    {
        return User::create(['name' => $input['name'], 'email' => $input['email'], 'password' => null]);
    }
}
