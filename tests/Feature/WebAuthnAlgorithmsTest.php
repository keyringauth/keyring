<?php

declare(strict_types=1);

use CBOR\ByteStringObject;
use CBOR\MapItem;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\TextStringObject;
use CBOR\UnsignedIntegerObject;
use Illuminate\Testing\TestResponse;
use Keyring\Enums\Assurance;
use Keyring\Facades\Keyring;
use Keyring\Factors\Password;
use Keyring\Factors\WebAuthn;
use Keyring\KeyringManager;
use Keyring\Models\Authenticator;
use Keyring\Testing\VirtualAuthenticator;
use Keyring\WebAuthn\Ceremonies;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Webauthn\CredentialRecord;

beforeEach(function () {
    Keyring::factors([Password::class, WebAuthn::passkeys()]);

    $this->user = taylor();
});

/**
 * Add the key as a passkey, and answer how the confirmation went.
 */
function addPasskey(VirtualAuthenticator $key): TestResponse
{
    test()->actingAs(test()->user)->verifiedWith(...test()->user->authenticators()->get());

    $options = test()->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->assertOk()->json('enrollment.options');
    $response = test()->postJson(route('keyring.authenticators.confirm', 'passkey'), ['credential' => $key->register($options)]);

    test()->post('/logout');

    return $response;
}

/**
 * Sign in with the key alone, and answer how that went.
 */
function signInWithPasskey(VirtualAuthenticator $key): TestResponse
{
    $options = test()->getJson(route('keyring.login.options', 'passkey'))->assertOk()->json('options');

    return test()->postJson(route('keyring.login.factor', 'passkey'), ['credential' => $key->assert($options)]);
}

function offeredAlgorithms(): array
{
    test()->actingAs(test()->user)->withAssurance(Assurance::AAL2);

    return array_column(test()->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->json('enrollment.options.pubKeyCredParams'), 'alg');
}

it('offers es256 and ed25519, and leaves rs256 out, unless the app says otherwise', function () {
    expect(offeredAlgorithms())->toBe([-7, -8]);

    config(['keyring.webauthn.algorithms' => ['RS256', 'ES256']]);

    expect(offeredAlgorithms())->toBe([-257, -7]);
});

it('takes an rs256 key once the app lists the algorithm', function () {
    config(['keyring.webauthn.algorithms' => ['ES256', 'EdDSA', 'RS256']]);

    $key = VirtualAuthenticator::rsa();

    addPasskey($key)->assertOk();
    signInWithPasskey($key)->assertOk();

    $this->assertAuthenticatedAs($this->user);
});

it('will not add a key that signs with an algorithm the app has not listed', function (VirtualAuthenticator $key, ?array $algorithms) {
    if ($algorithms !== null) {
        config(['keyring.webauthn.algorithms' => $algorithms]);
    }

    addPasskey($key)->assertUnprocessable();

    expect(Authenticator::count())->toBe(0);
})->with([
    'RS256 by default' => [fn () => VirtualAuthenticator::rsa(), null],
    'Ed25519 when only ES256 is listed' => [fn () => VirtualAuthenticator::eddsa(), ['ES256']],
    'ES256 when only Ed25519 is listed' => [fn () => new VirtualAuthenticator, ['EdDSA']],
    'ML-DSA-65 by default' => [fn () => mlDsaKey(65), null],
    'ML-DSA-44 when only ML-DSA-65 is listed' => [fn () => mlDsaKey(44), ['ML-DSA-65', 'ES256']],
    'ML-DSA-87 when only ML-DSA-44 is listed' => [fn () => mlDsaKey(87), ['ML-DSA-44']],
]);

it('will not add a key whose algorithm was turned off after it was offered', function () {
    config(['keyring.webauthn.algorithms' => ['ES256', 'RS256']]);

    $key = VirtualAuthenticator::rsa();

    $this->actingAs($this->user)->withAssurance(Assurance::AAL2);
    $options = $this->postJson(route('keyring.authenticators.store', 'passkey'), ['password' => 'password'])->json('enrollment.options');

    config(['keyring.webauthn.algorithms' => ['ES256']]);

    $this->postJson(route('keyring.authenticators.confirm', 'passkey'), ['credential' => $key->register($options)])->assertUnprocessable();

    expect(Authenticator::count())->toBe(0);
});

it('stops signing in with a key once its algorithm is turned off', function (VirtualAuthenticator $key, array $without) {
    config(['keyring.webauthn.algorithms' => ['ES256', 'EdDSA', 'RS256', 'ML-DSA-65']]);

    addPasskey($key)->assertOk();

    config(['keyring.webauthn.algorithms' => $without]);

    signInWithPasskey($key)->assertUnprocessable();

    $this->assertGuest();
})->with([
    'RS256' => [fn () => VirtualAuthenticator::rsa(), ['ES256', 'EdDSA', 'ML-DSA-65']],
    'Ed25519' => [fn () => VirtualAuthenticator::eddsa(), ['ES256', 'RS256', 'ML-DSA-65']],
    'ML-DSA-65' => [fn () => mlDsaKey(65), ['ES256', 'EdDSA']],
]);

it('will not add an rsa key shorter than 2048 bits, however low the app sets the floor', function (mixed $floor) {
    config(['keyring.webauthn.algorithms' => ['RS256'], 'keyring.webauthn.minimum_rsa_bits' => $floor]);

    addPasskey(VirtualAuthenticator::rsa(1024))->assertUnprocessable();

    expect(Authenticator::count())->toBe(0);
})->with([2048, 1024, 0, null]);

it('will not add an rsa key shorter than the floor the app raised', function () {
    config(['keyring.webauthn.algorithms' => ['RS256'], 'keyring.webauthn.minimum_rsa_bits' => 3072]);

    addPasskey(VirtualAuthenticator::rsa(2048))->assertUnprocessable();
    addPasskey(VirtualAuthenticator::rsa(3072))->assertOk();

    expect(Authenticator::count())->toBe(1);
});

it('fails a stored rsa key that is too short without relying on php turning warnings into exceptions', function (int $bits, int $floor) {
    config(['keyring.webauthn.algorithms' => ['RS256']]);

    // A key that got in some other way: registration itself would refuse it.
    app()->instance(Ceremonies::class, new class(app(KeyringManager::class)) extends Ceremonies
    {
        public function canVerify(CredentialRecord $record): bool
        {
            return true;
        }
    });

    $key = VirtualAuthenticator::rsa($bits);
    addPasskey($key)->assertOk();

    app()->forgetInstance(Ceremonies::class);
    config(['keyring.webauthn.minimum_rsa_bits' => $floor]);

    // Left to its default, the library only warns about a short key, and
    // with warnings swallowed like this the signature would then pass.
    set_error_handler(fn () => true);

    try {
        signInWithPasskey($key)->assertUnprocessable();
    } finally {
        restore_error_handler();
    }

    $this->assertGuest();
})->with([
    '1024 bits' => [1024, 2048],
    '2048 bits under a floor of 3072' => [2048, 3072],
]);

it('refuses to guess at algorithms when the list is empty or names one it does not know', function (array $algorithms) {
    config(['keyring.webauthn.algorithms' => $algorithms]);

    app(Ceremonies::class)->algorithms();
})->with([
    'empty' => [[]],
    'unknown' => [['ES256', 'PS256']],
    'misspelled ML-DSA' => [['ML-DSA-66']],
])->throws(LogicException::class);

it('offers ml-dsa only once the app lists it, in the order it lists it', function () {
    expect(offeredAlgorithms())->not->toContain(-48, -49, -50);

    config(['keyring.webauthn.algorithms' => ['ML-DSA-65', 'ML-DSA-87', 'ML-DSA-44', 'ES256', 'EdDSA']]);

    expect(offeredAlgorithms())->toBe([-49, -50, -48, -7, -8]);
})->skip(fn () => ! mlDsaSupported(), 'ML-DSA needs PHP built with OpenSSL 3.5 or newer.');

it('takes an ml-dsa key once the app lists its algorithm, and signs in with it', function (int $level) {
    config(['keyring.webauthn.algorithms' => ["ML-DSA-{$level}", 'ES256', 'EdDSA']]);

    $key = VirtualAuthenticator::mldsa($level);

    addPasskey($key)->assertOk();

    $record = app(Ceremonies::class)->record(Authenticator::query()->sole()->public_key);

    expect(app(Ceremonies::class)->algorithmOf($record))->toBe("ML-DSA-{$level}");

    signInWithPasskey($key)->assertOk();

    $this->assertAuthenticatedAs($this->user);
})->with([44, 65, 87])->skip(fn () => ! mlDsaSupported(), 'ML-DSA needs PHP built with OpenSSL 3.5 or newer.');

it('will not make an ml-dsa key of a level that does not exist', function () {
    VirtualAuthenticator::mldsa(50);
})->throws(InvalidArgumentException::class, 'ML-DSA has levels 44, 65 and 87, not 50.');

it('will not sign in with a signature an ml-dsa key did not make', function () {
    config(['keyring.webauthn.algorithms' => ['ML-DSA-65']]);

    $key = VirtualAuthenticator::mldsa(65);
    addPasskey($key)->assertOk();

    $options = $this->getJson(route('keyring.login.options', 'passkey'))->json('options');
    $assertion = $key->assert($options);
    $signature = Base64UrlSafe::decodeNoPadding($assertion['response']['signature']);
    $assertion['response']['signature'] = Base64UrlSafe::encodeUnpadded(substr_replace($signature, chr(ord($signature[100]) ^ 1), 100, 1));

    $this->postJson(route('keyring.login.factor', 'passkey'), ['credential' => $assertion])->assertUnprocessable();

    $this->assertGuest();
})->skip(fn () => ! mlDsaSupported(), 'ML-DSA needs PHP built with OpenSSL 3.5 or newer.');

it('will not add an ml-dsa key whose public key is not the length its algorithm\'s are', function (int $alg, int $length) {
    config(['keyring.webauthn.algorithms' => ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']]);

    $key = new class(algorithm: 'ML-DSA-44') extends VirtualAuthenticator
    {
        public int $alg = -48;

        public int $length = 1312;

        protected function publicKey(): string
        {
            return (string) MapObject::create([
                MapItem::create(UnsignedIntegerObject::create(1), UnsignedIntegerObject::create(7)),
                MapItem::create(UnsignedIntegerObject::create(3), NegativeIntegerObject::create($this->alg)),
                MapItem::create(NegativeIntegerObject::create(-1), ByteStringObject::create(str_pad(substr($this->mlDsaPublicKey(), 0, $this->length), $this->length, "\0"))),
            ]);
        }
    };
    $key->alg = $alg;
    $key->length = $length;

    addPasskey($key)->assertUnprocessable();

    expect(Authenticator::count())->toBe(0);
})->with([
    'ML-DSA-44 one byte short' => [-48, 1311],
    'ML-DSA-44 one byte long' => [-48, 1313],
    'ML-DSA-65 sized, marked ML-DSA-44' => [-48, 1952],
    'ML-DSA-44 sized, marked ML-DSA-65' => [-49, 1312],
    'ML-DSA-44 sized, marked ML-DSA-87' => [-50, 1312],
])->skip(fn () => ! mlDsaSupported(), 'ML-DSA needs PHP built with OpenSSL 3.5 or newer.');

it('will not add an ml-dsa key that is not an akp key', function () {
    config(['keyring.webauthn.algorithms' => ['ML-DSA-44']]);

    $key = new class(algorithm: 'ML-DSA-44') extends VirtualAuthenticator
    {
        protected function publicKey(): string
        {
            return (string) MapObject::create([
                MapItem::create(UnsignedIntegerObject::create(1), UnsignedIntegerObject::create(1)),  // kty: OKP
                MapItem::create(UnsignedIntegerObject::create(3), NegativeIntegerObject::create(-48)),
                MapItem::create(NegativeIntegerObject::create(-1), ByteStringObject::create($this->mlDsaPublicKey())),
            ]);
        }
    };

    addPasskey($key)->assertUnprocessable();

    expect(Authenticator::count())->toBe(0);
})->skip(fn () => ! mlDsaSupported(), 'ML-DSA needs PHP built with OpenSSL 3.5 or newer.');

/**
 * An ML-DSA-44 key whose COSE key has one thing written as CBOR text where
 * COSE has an integer or bytes: the key type, the algorithm, the labels or
 * the public key. The CBOR decoder would hand each over as if it weren't.
 */
function mlDsaKeyWrittenAsText(?string $asText): VirtualAuthenticator
{
    $key = new class(algorithm: 'ML-DSA-44') extends VirtualAuthenticator
    {
        public ?string $asText = null;

        public function coseKey(): string
        {
            return $this->publicKey();
        }

        protected function publicKey(): string
        {
            $label = fn (int $label) => $this->asText === 'labels' ? TextStringObject::create((string) $label) : ($label < 0 ? NegativeIntegerObject::create($label) : UnsignedIntegerObject::create($label));

            return (string) MapObject::create([
                MapItem::create($label(1), $this->asText === 'kty' ? TextStringObject::create('7') : UnsignedIntegerObject::create(7)),
                MapItem::create($label(3), $this->asText === 'alg' ? TextStringObject::create('-48') : NegativeIntegerObject::create(-48)),
                MapItem::create($label(-1), $this->asText === 'pub' ? TextStringObject::create($this->mlDsaPublicKey()) : ByteStringObject::create($this->mlDsaPublicKey())),
            ]);
        }
    };
    $key->asText = $asText;

    return $key;
}

it('will not add an ml-dsa key with its numbers or public key written as text', function (string $asText) {
    config(['keyring.webauthn.algorithms' => ['ML-DSA-44']]);

    addPasskey(mlDsaKeyWrittenAsText($asText))->assertUnprocessable();

    expect(Authenticator::count())->toBe(0);
})->with(['kty', 'alg', 'labels', 'pub'])->skip(fn () => ! mlDsaSupported(), 'ML-DSA needs PHP built with OpenSSL 3.5 or newer.');

it('will not sign in with a stored ml-dsa key whose numbers are written as text', function (string $asText) {
    config(['keyring.webauthn.algorithms' => ['ML-DSA-44']]);

    $key = mlDsaKeyWrittenAsText(null);
    addPasskey($key)->assertOk();
    signInWithPasskey($key)->assertOk();
    $this->post('/logout');

    // As an import from laravel/passkeys could bring one across.
    $key->asText = $asText;
    $authenticator = Authenticator::query()->sole();
    $authenticator->public_key = json_encode([...json_decode($authenticator->public_key, true), 'credentialPublicKey' => Base64UrlSafe::encodeUnpadded($key->coseKey())]);
    $authenticator->save();

    $record = app(Ceremonies::class)->record($authenticator->public_key);

    expect(app(Ceremonies::class)->canVerify($record))->toBeFalse();

    signInWithPasskey($key)->assertUnprocessable();

    $this->assertGuest();
})->with(['kty', 'alg', 'labels', 'pub'])->skip(fn () => ! mlDsaSupported(), 'ML-DSA needs PHP built with OpenSSL 3.5 or newer.');

it('signs in with a stored fido u2f key over a hash of the origin, as an es256 key', function () {
    $key = u2fKey();
    addPasskey($key)->assertOk();

    // As an import could bring one across: the bare point a U2F library kept.
    $authenticator = Authenticator::query()->sole();
    $authenticator->public_key = json_encode([...json_decode($authenticator->public_key, true), 'credentialPublicKey' => Base64UrlSafe::encodeUnpadded($key->u2fPoint())]);
    $authenticator->save();

    $ceremonies = app(Ceremonies::class);
    $record = $ceremonies->record($authenticator->public_key);

    expect($ceremonies->canVerify($record))->toBeTrue()
        ->and($ceremonies->algorithmOf($record))->toBe('ES256');

    // A U2F key hashes the origin where a passkey hashes the relying party.
    signInWithPasskey($key)->assertUnprocessable();
    $this->assertGuest();

    $key->overOrigin = true;
    signInWithPasskey($key)->assertOk();
    $this->assertAuthenticatedAs($this->user);

    // Taken as ES256, so only while the app takes that.
    config(['keyring.webauthn.algorithms' => ['EdDSA']]);

    expect($ceremonies->canVerify($record))->toBeFalse()
        ->and($ceremonies->algorithmOf($record))->toBe('ES256');
});

it('names the algorithm each key signs with', function (Closure $key, string $name) {
    config(['keyring.webauthn.algorithms' => ['ES256', 'EdDSA', 'RS256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']]);

    addPasskey($key())->assertOk();

    $ceremonies = app(Ceremonies::class);

    expect($ceremonies->algorithmOf($ceremonies->record(Authenticator::query()->sole()->public_key)))->toBe($name);
})->with([
    'ES256' => [fn () => new VirtualAuthenticator, 'ES256'],
    'EdDSA' => [fn () => VirtualAuthenticator::eddsa(), 'EdDSA'],
    'RS256' => [fn () => VirtualAuthenticator::rsa(), 'RS256'],
    'ML-DSA-44' => [fn () => mlDsaKey(44), 'ML-DSA-44'],
    'ML-DSA-65' => [fn () => mlDsaKey(65), 'ML-DSA-65'],
    'ML-DSA-87' => [fn () => mlDsaKey(87), 'ML-DSA-87'],
]);

it('leaves ml-dsa out on a server whose openssl cannot check it', function () {
    app()->instance(Ceremonies::class, new class(app(KeyringManager::class)) extends Ceremonies
    {
        public function supports(string $name): bool
        {
            return ! str_starts_with($name, 'ML-DSA') && parent::supports($name);
        }
    });

    config(['keyring.webauthn.algorithms' => ['ML-DSA-65', 'ES256']]);

    expect(offeredAlgorithms())->toBe([-7]);

    config(['keyring.webauthn.algorithms' => ['ML-DSA-65']]);

    expect(fn () => app(Ceremonies::class)->algorithms())->toThrow(LogicException::class, 'ML-DSA needs OpenSSL 3.5 or newer');
});

/**
 * An ES256 key whose COSE key has one more label (-5), holding arrays
 * $levels deep, and whose sign-in answers carry extensions holding them
 * as deep when $extensions is set.
 */
function nestedKey(int $levels, bool $extensions = false): VirtualAuthenticator
{
    $key = new class extends VirtualAuthenticator
    {
        public int $levels = 0;

        public bool $extensions = false;

        protected function publicKey(): string
        {
            return "\xa6".substr(parent::publicKey(), 1)."\x24".str_repeat("\x81", $this->levels)."\x00";
        }

        protected function authenticatorData(string $rpId, bool $attested): string
        {
            $data = parent::authenticatorData($rpId, $attested);

            if ($attested || ! $this->extensions) {
                return $data;
            }

            $data[32] = chr(ord($data[32]) | 0x80);

            return $data."\xa1\x61a".str_repeat("\x81", $this->levels)."\x00";
        }
    };
    $key->levels = $levels;
    $key->extensions = $extensions;

    return $key;
}

it('adds a key nested as deep as the go module and rust crate read, and no deeper', function () {
    // The key's map, then 15 arrays: the 0 is 16 levels down.
    $key = nestedKey(15);
    addPasskey($key)->assertOk();
    signInWithPasskey($key)->assertOk();
    $this->post('/logout');

    addPasskey(nestedKey(16))->assertUnprocessable();

    expect(Authenticator::count())->toBe(1);
});

it('will not sign in with extensions nested deeper than the go module and rust crate read', function () {
    $key = nestedKey(15, extensions: true);
    addPasskey($key)->assertOk();

    signInWithPasskey($key)->assertOk();
    $this->post('/logout');

    $key->levels = 16;
    signInWithPasskey($key)->assertUnprocessable();
    $this->assertGuest();
});

it('cannot verify a stored key nested deeper than the go module and rust crate read', function () {
    $key = nestedKey(15);
    addPasskey($key)->assertOk();

    $ceremonies = app(Ceremonies::class);
    $stored = json_decode(Authenticator::query()->sole()->public_key, true);

    expect($ceremonies->canVerify($ceremonies->record(json_encode($stored))))->toBeTrue();

    // One more array around the 0 at its end.
    $stored['credentialPublicKey'] = Base64UrlSafe::encodeUnpadded(substr(Base64UrlSafe::decodeNoPadding($stored['credentialPublicKey']), 0, -1)."\x81\x00");

    expect($ceremonies->canVerify($ceremonies->record(json_encode($stored))))->toBeFalse();
});
