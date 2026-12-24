<?php

declare(strict_types=1);

namespace Keyring\Models;

use Carbon\CarbonInterface;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Attributes\Table;
use Illuminate\Database\Eloquent\Attributes\Unguarded;
use Illuminate\Database\Eloquent\Attributes\UseFactory;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Arr;
use Keyring\Contracts\Factor;
use Keyring\Database\Factories\AuthenticatorFactory;
use Keyring\Facades\Keyring;
use Keyring\Models\Concerns\BelongsToUser;
use Keyring\Sso\TokenRevocations;
use Keyring\Support\FailureCounts;
use LogicException;

/**
 * One way a user can prove who they are: a TOTP app, a security key, a set of
 * recovery codes. Factors without stored state (like the password) are
 * represented by unsaved "virtual" authenticators.
 *
 * @property string $id
 * @property string $factor
 * @property string $name
 * @property string|null $secret
 * @property string|null $credential_id
 * @property string|null $public_key
 * @property int $sign_count
 * @property string|null $aaguid
 * @property string|null $attestation
 * @property list<string>|null $transports
 * @property array<string, mixed>|null $meta
 * @property bool $is_default
 * @property CarbonInterface|null $confirmed_at
 * @property CarbonInterface|null $last_used_at
 * @property CarbonInterface|null $created_at
 */
#[Table('keyring_authenticators')]
#[Unguarded]
#[Hidden('secret', 'public_key', 'credential_id', 'authenticatable_type', 'authenticatable_id')]
#[UseFactory(AuthenticatorFactory::class)]
class Authenticator extends Model
{
    /** @use HasFactory<AuthenticatorFactory> */
    use BelongsToUser, HasFactory, HasUlids;

    /**
     * Failures in a row are counted against the authenticator, so they go
     * with it. One the cap got refused is set up again by removing it and
     * adding it back, and the new one starts from nothing. A link at a
     * provider that revokes has its refresh token revoked.
     */
    protected static function booted(): void
    {
        static::deleted(function (self $authenticator) {
            app(FailureCounts::class)->forget($authenticator);
            app(TokenRevocations::class)->revoke($authenticator);
        });
    }

    protected function casts(): array
    {
        return [
            'secret' => 'encrypted',
            'transports' => 'array',
            'meta' => 'array',
            'is_default' => 'boolean',
            'sign_count' => 'integer',
            'confirmed_at' => 'datetime',
            'last_used_at' => 'datetime',
        ];
    }

    /**
     * An unsaved authenticator for factors that keep their state elsewhere.
     */
    public static function virtual(Factor $factor, Authenticatable&Model $user, string $name): self
    {
        $authenticator = new (Keyring::authenticatorModel())([
            'id' => $factor->key(),
            'factor' => $factor->key(),
            'name' => $name,
            'confirmed_at' => $user->getAttribute('created_at'),
        ]);

        // With the owner's type and ID set, as a stored one has, a copy
        // without the user loaded can look them up again.
        $authenticator->authenticatable()->associate($user);

        return $authenticator;
    }

    /**
     * A copy to put on the queue: a new instance and not a clone, so it has
     * none of the earlier values a clone keeps (a secret saved just before
     * it was deleted among them), no secret, and nothing loaded with it.
     */
    public function forQueue(): static
    {
        return $this->newInstance(exists: $this->exists)
            ->setRawAttributes(Arr::except($this->getAttributes(), ['secret']), sync: true);
    }

    /**
     * Unlike Keyring's other records, an authenticator always has a user:
     * they're deleted with the user. So this throws rather than returning
     * null, and callers don't need to check.
     */
    public function user(): Authenticatable&Model
    {
        $user = $this->authenticatable;

        return $user instanceof Authenticatable ? $user : throw new LogicException('The authenticator has no user.');
    }

    public function factor(): Factor
    {
        return Keyring::factor($this->factor);
    }

    public function isVirtual(): bool
    {
        return ! $this->exists && $this->id === $this->factor;
    }

    /**
     * A name is stored as valid UTF-8, without NUL characters, whatever
     * saves it through the model: an import, your own code, a factor of
     * your own. Keyring's forms refuse one that isn't, and what's left of
     * one is kept rather than breaking the pages and the log entries that
     * show it.
     *
     * @return Attribute<string, string>
     */
    protected function name(): Attribute
    {
        return Attribute::make(set: fn (mixed $value) => is_string($value) ? str_replace("\0", '', mb_scrub($value, 'UTF-8')) : $value);
    }

    public function markAsUsed(): void
    {
        if (! $this->isVirtual()) {
            $this->forceFill(['last_used_at' => now()])->save();
        }
    }

    public function meta(string $key, mixed $default = null): mixed
    {
        return data_get($this->meta, $key, $default);
    }

    public function withMeta(string $key, mixed $value): static
    {
        $meta = $this->meta ?? [];
        data_set($meta, $key, $value);
        $this->meta = $meta;

        return $this;
    }

    /**
     * @param  Builder<static>  $query
     */
    #[Scope]
    protected function confirmed(Builder $query): void
    {
        $query->whereNotNull('confirmed_at');
    }
}
