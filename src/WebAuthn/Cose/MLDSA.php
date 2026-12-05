<?php

declare(strict_types=1);

namespace Keyring\WebAuthn\Cose;

use Cose\Algorithm\Signature\Signature;
use Cose\Key\Key;
use InvalidArgumentException;
use LogicException;
use RuntimeException;

/**
 * ML-DSA (FIPS 204), the post-quantum signature, for WebAuthn: pure ML-DSA
 * with an empty context, over the same bytes as any other algorithm signs.
 * Checked with OpenSSL, which has it from 3.5. web-auth/cose-lib doesn't
 * know these algorithms yet.
 *
 * Keyring only verifies with it. Signing is left to authenticators.
 */
abstract class MLDSA implements Signature
{
    public const int ID = 0;

    public const int PUBLIC_KEY_LENGTH = 0;

    public const int SIGNATURE_LENGTH = 0;

    /**
     * The last byte of the algorithm's object identifier, which is
     * 2.16.840.1.101.3.4.3.17, .18 or .19.
     */
    protected const string OID_LAST = '';

    /**
     * Whether this server's OpenSSL can check each algorithm, by class.
     *
     * @var array<class-string<self>, bool>
     */
    private static array $supported = [];

    final public function __construct()
    {
        if (! static::isSupported()) {
            throw new RuntimeException('ML-DSA needs PHP built with OpenSSL 3.5 or newer.');
        }
    }

    public static function create(): static
    {
        return new static;
    }

    public static function identifier(): int
    {
        return static::ID;
    }

    /**
     * Whether OpenSSL can read a public key for the algorithm, which it can
     * from 3.5 on. Asked once.
     */
    public static function isSupported(): bool
    {
        return self::$supported[static::class] ??= self::readable(static::publicKeyPem(str_repeat("\0", static::PUBLIC_KEY_LENGTH)));
    }

    public function sign(string $data, Key $key): string
    {
        throw new LogicException('Keyring only verifies ML-DSA signatures.');
    }

    /**
     * @throws InvalidArgumentException when the key isn't an AKP key for this
     *                                  algorithm, with a public key of its length
     */
    public function verify(string $data, Key $key, string $signature): bool
    {
        $key = AkpKey::create($key->getData());

        if ($key->alg() !== static::ID) {
            throw new InvalidArgumentException('The key is for another algorithm.');
        }

        if (strlen($signature) !== static::SIGNATURE_LENGTH) {
            return false;
        }

        // Algorithm 0: no digest. ML-DSA hashes the message itself.
        $verified = openssl_verify($data, $signature, static::publicKeyPem($key->pub()), 0) === 1;

        self::clearErrors();

        return $verified;
    }

    /**
     * A raw public key as the PEM SubjectPublicKeyInfo OpenSSL reads: the
     * algorithm's NIST object identifier, with no parameters, and the key
     * whole as the bit string.
     */
    public static function publicKeyPem(string $pub): string
    {
        $algorithm = "\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03".static::OID_LAST;
        $bits = "\x03\x82".pack('n', strlen($pub) + 1)."\x00".$pub;
        $der = "\x30\x82".pack('n', strlen($algorithm.$bits)).$algorithm.$bits;

        return "-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($der), 64, "\n")."-----END PUBLIC KEY-----\n";
    }

    protected static function readable(string $pem): bool
    {
        $readable = openssl_pkey_get_public($pem) !== false;

        self::clearErrors();

        return $readable;
    }

    /**
     * OpenSSL keeps its errors in a queue until they're read, where the next
     * failure would report them as its own.
     */
    protected static function clearErrors(): void
    {
        while (openssl_error_string() !== false) {
            //
        }
    }
}
