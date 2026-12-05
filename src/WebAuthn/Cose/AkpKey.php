<?php

declare(strict_types=1);

namespace Keyring\WebAuthn\Cose;

use Cose\Key\Key;
use InvalidArgumentException;

/**
 * A COSE key of type AKP (algorithm key pair, kty 7), as an ML-DSA passkey
 * sends it: its algorithm, and its public key as the raw FIPS 204 encoding
 * in "pub" (label -1). web-auth/cose-lib doesn't know this key type yet.
 *
 * A key is refused here when its algorithm isn't an ML-DSA one Keyring
 * knows, or its public key isn't the length that algorithm's are.
 */
class AkpKey extends Key
{
    public const int TYPE_AKP = 7;

    public const int DATA_PUB = -1;

    /**
     * How long each algorithm's public keys are, in bytes.
     *
     * @var array<int, int>
     */
    public const array PUBLIC_KEY_LENGTHS = [
        MLDSA44::ID => MLDSA44::PUBLIC_KEY_LENGTH,
        MLDSA65::ID => MLDSA65::PUBLIC_KEY_LENGTH,
        MLDSA87::ID => MLDSA87::PUBLIC_KEY_LENGTH,
    ];

    /**
     * @param  array<int|string, mixed>  $data
     */
    public function __construct(array $data)
    {
        parent::__construct($data);

        if ($this->type() !== self::TYPE_AKP) {
            throw new InvalidArgumentException('Invalid AKP key: the key type is not AKP (7).');
        }

        $length = self::PUBLIC_KEY_LENGTHS[$this->alg()] ?? throw new InvalidArgumentException('Invalid AKP key: the algorithm is not ML-DSA-44, ML-DSA-65 or ML-DSA-87.');

        if (! $this->has(self::DATA_PUB) || ! is_string($this->get(self::DATA_PUB))) {
            throw new InvalidArgumentException('Invalid AKP key: the public key is missing.');
        }

        if (strlen($this->get(self::DATA_PUB)) !== $length) {
            throw new InvalidArgumentException("Invalid AKP key: the public key is not the {$length} bytes its algorithm's are.");
        }
    }

    /**
     * @param  array<int|string, mixed>  $data
     */
    public static function create(array $data): self
    {
        return new self($data);
    }

    /**
     * The raw public key.
     */
    public function pub(): string
    {
        $pub = $this->get(self::DATA_PUB);
        assert(is_string($pub));

        return $pub;
    }
}
