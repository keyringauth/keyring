<?php

declare(strict_types=1);

namespace Keyring\WebAuthn\Cose;

use CBOR\ByteStringObject;
use CBOR\CBORObject;
use CBOR\IndefiniteLengthByteStringObject;
use CBOR\IndefiniteLengthMapObject;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\UnsignedIntegerObject;
use Cose\Key\Key;
use InvalidArgumentException;

/**
 * A COSE key of type AKP (algorithm key pair, kty 7), as an ML-DSA passkey
 * sends it: its algorithm, and its public key as the raw FIPS 204 encoding
 * in "pub" (label -1). web-auth/cose-lib doesn't know this key type yet.
 *
 * A key is refused here when its algorithm isn't an ML-DSA one Keyring
 * knows, or its public key isn't the length that algorithm's are. Read
 * from CBOR with fromCbor(), it's refused too when its key type, algorithm
 * or public key isn't written as the type COSE gives it.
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
     * An AKP key from the CBOR map it's stored as. The CBOR decoder hands
     * integers over as numeric strings, so normalized, a key type or
     * algorithm written as text ("7", "-48"), or a label written as text,
     * would pass for the integer. As the Go module and the Rust crate read
     * one, the key type (label 1) and algorithm (label 3) have to be CBOR
     * integers under integer labels, and the public key (label -1) a byte
     * string under an integer label.
     *
     * @throws InvalidArgumentException when it isn't such a key
     */
    public static function fromCbor(CBORObject $map): self
    {
        if (! $map instanceof MapObject && ! $map instanceof IndefiniteLengthMapObject) {
            throw new InvalidArgumentException('Invalid AKP key: it is not a CBOR map.');
        }

        $fields = [];

        foreach ($map as $item) {
            $label = $item->getKey();

            if ($label instanceof UnsignedIntegerObject || $label instanceof NegativeIntegerObject) {
                $fields[(int) $label->normalize()] = $item->getValue();
            }
        }

        $integer = fn (?CBORObject $value) => $value instanceof UnsignedIntegerObject || $value instanceof NegativeIntegerObject;

        if (! $integer($fields[self::TYPE] ?? null) || ! $integer($fields[self::ALG] ?? null)) {
            throw new InvalidArgumentException('Invalid AKP key: the key type and algorithm are not CBOR integers.');
        }

        $pub = $fields[self::DATA_PUB] ?? null;

        if (! $pub instanceof ByteStringObject && ! $pub instanceof IndefiniteLengthByteStringObject) {
            throw new InvalidArgumentException('Invalid AKP key: the public key is not a CBOR byte string.');
        }

        return self::create($map->normalize());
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
