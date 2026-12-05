<?php

declare(strict_types=1);

use Cose\Key\Key;
use Keyring\WebAuthn\Cose\AkpKey;
use Keyring\WebAuthn\Cose\MLDSA;
use Keyring\WebAuthn\Cose\MLDSA44;
use Keyring\WebAuthn\Cose\MLDSA65;
use Keyring\WebAuthn\Cose\MLDSA87;

/**
 * A key pair for the algorithm, made from a seed as the virtual
 * authenticator makes them, and its public key as a COSE key.
 *
 * @param  class-string<MLDSA>  $algorithm
 * @return array{OpenSSLAsymmetricKey, Key}
 */
function mlDsaKeyPair(string $algorithm): array
{
    $der = "\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03".chr(0x11 + array_search($algorithm, [MLDSA44::class, MLDSA65::class, MLDSA87::class], true))."\x04\x22\x80\x20".random_bytes(32);
    $private = openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n".chunk_split(base64_encode($der), 64, "\n")."-----END PRIVATE KEY-----\n");
    $pem = openssl_pkey_get_details($private)['key'];
    $pub = substr(base64_decode(preg_replace('/-----[^-]+-----|\s/', '', $pem)), 22);

    // As the CBOR decoder hands a key over: integers as numeric strings.
    return [$private, Key::create(['1' => '7', '3' => (string) $algorithm::ID, '-1' => $pub])];
}

it('checks a signature against the key that made it, over exactly what was signed', function (string $algorithm, int $signatureLength) {
    [$private, $key] = mlDsaKeyPair($algorithm);

    openssl_sign('authenticator data and client data hash', $signature, $private, 0);

    expect(strlen($signature))->toBe($signatureLength)
        ->and($algorithm::publicKeyPem($key->get(-1)))->toBe(openssl_pkey_get_details($private)['key'])
        ->and($algorithm::create()->verify('authenticator data and client data hash', $key, $signature))->toBeTrue()
        ->and($algorithm::create()->verify('authenticator data and client data hasH', $key, $signature))->toBeFalse()
        ->and($algorithm::create()->verify('authenticator data and client data hash', $key, substr($signature, 1)))->toBeFalse()
        ->and($algorithm::create()->verify('authenticator data and client data hash', $key, $signature."\0"))->toBeFalse()
        ->and($algorithm::create()->verify('authenticator data and client data hash', mlDsaKeyPair($algorithm)[1], $signature))->toBeFalse();
})->with([
    'ML-DSA-44' => [MLDSA44::class, 2420],
    'ML-DSA-65' => [MLDSA65::class, 3309],
    'ML-DSA-87' => [MLDSA87::class, 4627],
]);

it('has the cose numbers the registry gives ml-dsa', function () {
    expect([MLDSA44::identifier(), MLDSA65::identifier(), MLDSA87::identifier()])->toBe([-48, -49, -50]);
});

it('will not verify with a key made for another algorithm', function () {
    [, $key] = mlDsaKeyPair(MLDSA44::class);

    MLDSA65::create()->verify('data', $key, str_repeat("\0", MLDSA65::SIGNATURE_LENGTH));
})->throws(InvalidArgumentException::class);

it('refuses an akp key that is not an ml-dsa key keyring knows, or whose public key is the wrong length', function (array $data) {
    AkpKey::create($data);
})->with([
    'not akp' => [[1 => 1, 3 => -48, -1 => str_repeat("\0", 1312)]],
    'no algorithm' => [[1 => 7, -1 => str_repeat("\0", 1312)]],
    'another algorithm' => [[1 => 7, 3 => -51, -1 => str_repeat("\0", 1312)]],
    'no public key' => [[1 => 7, 3 => -48]],
    'a public key that is not bytes' => [[1 => 7, 3 => -48, -1 => 1312]],
    'too short' => [[1 => 7, 3 => -49, -1 => str_repeat("\0", 1951)]],
    'too long' => [[1 => 7, 3 => -50, -1 => str_repeat("\0", 2593)]],
])->throws(InvalidArgumentException::class);

it('refuses an ml-dsa-87 key with a public key that is too long for the length, not the algorithm', function () {
    AkpKey::create([1 => 7, 3 => -50, -1 => str_repeat("\0", 2593)]);
})->throws(InvalidArgumentException::class, 'the public key is not the 2592 bytes');

it('will not sign', function () {
    MLDSA44::create()->sign('data', mlDsaKeyPair(MLDSA44::class)[1]);
})->throws(LogicException::class);

it('will not be made where openssl cannot check ml-dsa', function () {
    $supported = new ReflectionProperty(MLDSA::class, 'supported');
    $before = $supported->getValue();
    $supported->setValue(null, [MLDSA65::class => false]);

    try {
        expect(MLDSA65::isSupported())->toBeFalse()
            ->and(fn () => MLDSA65::create())->toThrow(RuntimeException::class, 'ML-DSA needs PHP built with OpenSSL 3.5 or newer.');
    } finally {
        $supported->setValue(null, $before);
    }
});
