<?php

declare(strict_types=1);

namespace Keyring\WebAuthn\Cose;

/**
 * ML-DSA-87 (FIPS 204), COSE algorithm -50.
 */
final class MLDSA87 extends MLDSA
{
    public const int ID = -50;

    public const int PUBLIC_KEY_LENGTH = 2592;

    public const int SIGNATURE_LENGTH = 4627;

    protected const string OID_LAST = "\x13";
}
