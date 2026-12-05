<?php

declare(strict_types=1);

namespace Keyring\WebAuthn\Cose;

/**
 * ML-DSA-65 (FIPS 204), COSE algorithm -49.
 */
final class MLDSA65 extends MLDSA
{
    public const int ID = -49;

    public const int PUBLIC_KEY_LENGTH = 1952;

    public const int SIGNATURE_LENGTH = 3309;

    protected const string OID_LAST = "\x12";
}
