<?php

declare(strict_types=1);

use Keyring\WebAuthn\CborDepth;

/**
 * An array in an array, $levels deep, with 0 in the innermost: the 0 is
 * $levels levels below the outer array.
 */
function nested(int $levels): string
{
    return str_repeat("\x81", $levels)."\x00";
}

/**
 * Authenticator data with these flags, then what follows the count.
 */
function authenticatorDataWith(int $flags, string $rest): string
{
    return str_repeat("\0", 32).chr($flags)."\0\0\0\0".$rest;
}

it('takes cbor nested as deep as the go module and rust crate do, and no deeper', function () {
    expect(CborDepth::LIMIT)->toBe(16)
        ->and(CborDepth::exceeded(nested(16)))->toBeFalse()
        ->and(CborDepth::exceeded(nested(17)))->toBeTrue()
        // A map's keys and values, and a tag's content, are a level down.
        ->and(CborDepth::exceeded("\xa1\x00".nested(15)))->toBeFalse()
        ->and(CborDepth::exceeded("\xa1\x00".nested(16)))->toBeTrue()
        ->and(CborDepth::exceeded("\xa1".nested(16)."\x00"))->toBeTrue()
        ->and(CborDepth::exceeded("\xc6".nested(15)))->toBeFalse()
        ->and(CborDepth::exceeded("\xc6".nested(16)))->toBeTrue()
        // Indefinite lengths, whose chunks aren't a level down.
        ->and(CborDepth::exceeded(str_repeat("\x9f", 16)."\x5f\x41a\xff".str_repeat("\xff", 16)))->toBeFalse()
        ->and(CborDepth::exceeded(str_repeat("\x9f", 17)."\x00".str_repeat("\xff", 17)))->toBeTrue()
        ->and(CborDepth::exceeded("\xbf\x00".nested(16)."\xff"))->toBeTrue()
        // Counts in the bytes after the head, and what has no items.
        ->and(CborDepth::exceeded("\x98\x02\x00".nested(16)))->toBeTrue()
        ->and(CborDepth::exceeded("\x83\x19\x01\x00\x58\x01a".nested(16)))->toBeTrue()
        ->and(CborDepth::exceeded("\x82\xf9\x3c\x00".nested(16)))->toBeTrue();
});

it('leaves cbor that is not well formed to the library', function (string $data) {
    expect(CborDepth::exceeded($data))->toBeFalse();
})->with([
    'nothing' => [''],
    'cut short' => ["\x82\x00"],
    'a string longer than what is left' => ["\x63ab"],
    'a count longer than there is' => ["\x9b\xff\xff\xff\xff\xff\xff\xff\xff\x00"],
    'reserved information' => ["\x1c"],
]);

it('looks at the key and the extensions in authenticator data, each from where it starts', function () {
    $key = fn (int $levels) => "\xa1\x01".nested($levels);
    $attested = fn (string $key) => str_repeat("\0", 16)."\x00\x02ab".$key;

    expect(CborDepth::exceededInAuthenticatorData(authenticatorDataWith(0x01, '')))->toBeFalse()
        ->and(CborDepth::exceededInAuthenticatorData(authenticatorDataWith(0x41, $attested($key(15)))))->toBeFalse()
        ->and(CborDepth::exceededInAuthenticatorData(authenticatorDataWith(0x41, $attested($key(16)))))->toBeTrue()
        ->and(CborDepth::exceededInAuthenticatorData(authenticatorDataWith(0x81, $key(15))))->toBeFalse()
        ->and(CborDepth::exceededInAuthenticatorData(authenticatorDataWith(0x81, $key(16))))->toBeTrue()
        ->and(CborDepth::exceededInAuthenticatorData(authenticatorDataWith(0xC1, $attested($key(15)).$key(16))))->toBeTrue()
        ->and(CborDepth::exceededInAuthenticatorData('short'))->toBeFalse();
});
