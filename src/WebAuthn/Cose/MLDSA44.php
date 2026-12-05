<?php

declare(strict_types=1);

namespace Keyring\WebAuthn\Cose;

/**
 * ML-DSA-44 (FIPS 204), COSE algorithm -48.
 */
final class MLDSA44 extends MLDSA
{
    public const int ID = -48;

    public const int PUBLIC_KEY_LENGTH = 1312;

    public const int SIGNATURE_LENGTH = 2420;

    protected const string OID_LAST = "\x11";
}
