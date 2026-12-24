<?php

declare(strict_types=1);

namespace Keyring\WebAuthn;

use LengthException;
use UnexpectedValueException;

/**
 * How deep the CBOR a passkey sends may nest: arrays, maps and tags inside
 * each other, LIMIT levels below the value they start in, as the Go module
 * and the Rust crate read it. A COSE key or an attestation object needs a
 * handful. spomky-labs/cbor-php takes a thousand, so what it would take
 * past LIMIT is refused here first, for the ports to answer alike.
 *
 * Only the depth is looked at. CBOR that isn't well formed is left for the
 * library to refuse.
 */
class CborDepth
{
    public const int LIMIT = 16;

    /**
     * Whether the CBOR value $data starts with nests deeper than LIMIT.
     */
    public static function exceeded(string $data): bool
    {
        return self::exceededAt($data, function (string $data, int &$at) {
            self::walk($data, $at, 0);
        });
    }

    /**
     * Whether a value in authenticator data, the attested credential's
     * public key or the extensions, each read from where it starts, nests
     * deeper than LIMIT.
     */
    public static function exceededInAuthenticatorData(string $data): bool
    {
        return self::exceededAt($data, function (string $data, int &$at) {
            $flags = self::byte($data, 32);
            $at = 37;

            if (($flags & 0x40) !== 0) {
                $at += 16;
                $at += 2 + ((self::byte($data, $at) << 8) | self::byte($data, $at + 1));
                self::walk($data, $at, 0);
            }

            if (($flags & 0x80) !== 0) {
                self::walk($data, $at, 0);
            }
        });
    }

    /**
     * @param  callable(string, int&): void  $read
     */
    protected static function exceededAt(string $data, callable $read): bool
    {
        $at = 0;

        try {
            $read($data, $at);
        } catch (LengthException) {
            return true;
        } catch (UnexpectedValueException) {
            return false;
        }

        return false;
    }

    /**
     * Read past the value at $at, $depth levels down, as the Go module's
     * decoder does: an array's items, a map's keys and values and a tag's
     * content are a level further down; a chunk of an indefinite-length
     * string isn't.
     *
     * @throws LengthException when it nests deeper than LIMIT
     * @throws UnexpectedValueException when it isn't well formed
     */
    protected static function walk(string $data, int &$at, int $depth): void
    {
        if ($depth > self::LIMIT) {
            throw new LengthException('CBOR nested deeper than '.self::LIMIT.' levels.');
        }

        $head = self::byte($data, $at++);
        $major = $head >> 5;
        $info = $head & 0x1F;
        $argument = $info;

        if ($info >= 24 && $info <= 27) {
            $argument = 0;

            for ($i = 0; $i < 1 << ($info - 24); $i++) {
                $argument = ($argument << 8) | self::byte($data, $at++);
            }
        } elseif ($info > 27 && $info !== 31) {
            throw new UnexpectedValueException('Reserved additional information.');
        }

        // An 8-byte count wraps past PHP_INT_MAX: more than there is anyway.
        if ($argument < 0 || $argument > strlen($data)) {
            $argument = strlen($data) + 1;
        }

        $indefinite = $info === 31;

        match ($major) {
            2, 3 => $indefinite ? self::items($data, $at, true, 0, $depth) : $at += $argument,
            4 => self::items($data, $at, $indefinite, $argument, $depth + 1),
            5 => self::items($data, $at, $indefinite, $argument * 2, $depth + 1),
            6 => self::walk($data, $at, $depth + 1),
            default => null,
        };

        if ($at > strlen($data)) {
            throw new UnexpectedValueException('Cut short.');
        }
    }

    /**
     * Read past $count values at $depth, or up to a break when there's no
     * count.
     */
    protected static function items(string $data, int &$at, bool $indefinite, int $count, int $depth): void
    {
        for ($i = 0; $indefinite || $i < $count; $i++) {
            if ($indefinite && self::byte($data, $at) === 0xFF) {
                $at++;

                return;
            }

            self::walk($data, $at, $depth);
        }
    }

    /**
     * @throws UnexpectedValueException past the end
     */
    protected static function byte(string $data, int $at): int
    {
        if ($at >= strlen($data)) {
            throw new UnexpectedValueException('Cut short.');
        }

        return ord($data[$at]);
    }
}
