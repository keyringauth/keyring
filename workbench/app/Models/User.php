<?php

declare(strict_types=1);

namespace Workbench\App\Models;

use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\Table;
use Illuminate\Database\Eloquent\Attributes\Unguarded;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Keyring\Concerns\HasKeyring;

/**
 * The contract app's user, as a new Laravel app's would be once Keyring is
 * installed.
 *
 * @property string $name
 */
#[Unguarded]
#[Hidden('password', 'remember_token')]
#[Table(name: 'users')]
class User extends Authenticatable implements MustVerifyEmail
{
    use HasKeyring, Notifiable;

    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'password' => 'hashed',
        ];
    }
}
