import { webauthnOrigin } from './config'
import { type Added, addPasskey, type User } from './hooks'

/** The post-quantum signatures of FIPS 204, by their WebAuthn names. */
export type MLDSA = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'

/** The signatures a virtual passkey can make. */
export type Algorithm = 'ES256' | MLDSA

/** Each ML-DSA level's COSE algorithm number, which COSE writes as a negative integer. */
export const ML_DSA_COSE: Record<MLDSA, number> = { 'ML-DSA-44': -48, 'ML-DSA-65': -49, 'ML-DSA-87': -50 }

/**
 * A software passkey: a key pair that answers navigator.credentials.get()
 * options the way a platform authenticator does, with real signatures. By
 * default it's P-256, signing ES256, and can be registered through the
 * passkeys hook, so a test can sign in with it without running an
 * enrollment. An ML-DSA one (`create('ML-DSA-65')`) signs with pure ML-DSA
 * and an empty context, and is added by an enrollment, since the hook
 * only takes P-256 keys.
 */
export class VirtualPasskey {
  counter = 0
  userHandle: string | null = null

  protected constructor(
    readonly rawId: Uint8Array<ArrayBuffer>,
    protected readonly keys: CryptoKeyPair,
    readonly algorithm: Algorithm,
  ) {}

  static async create(algorithm: Algorithm = 'ES256'): Promise<VirtualPasskey> {
    const keys = algorithm === 'ES256'
      ? await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
      : await crypto.subtle.generateKey({ name: algorithm }, true, ['sign', 'verify']) as CryptoKeyPair

    return new VirtualPasskey(crypto.getRandomValues(new Uint8Array(32)), keys, algorithm)
  }

  /** A new ES256 passkey, registered for the user, now or `addedDaysAgo` days ago. */
  static async for(user: User, added: Added = {}): Promise<VirtualPasskey> {
    const passkey = await VirtualPasskey.create()
    const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', passkey.keys.publicKey)

    passkey.userHandle = await addPasskey(user, passkey.id, { kty, crv, x, y }, added)

    return passkey
  }

  get id(): string {
    return base64url(this.rawId)
  }

  /**
   * Answer navigator.credentials.create() for these options, as a
   * platform authenticator does with `none` attestation: the key it makes
   * is this one, and it knows its user by the options' user ID from then
   * on. The JSON is what PublicKeyCredential.toJSON() gives. `change.key`
   * gets the COSE public key, and `change.attestationObject` the CBOR
   * attestation object, and each returns what's sent in its place, for a
   * test of an answer written in a way a server should refuse.
   */
  async attest(
    options: { challenge: string, rp: { id: string }, user: { id: string } },
    origin: string = webauthnOrigin(),
    change: { key?: (cose: Uint8Array) => Uint8Array, attestationObject?: (object: Uint8Array) => Uint8Array } = {},
  ): Promise<Record<string, any>> {
    const clientData = new TextEncoder().encode(JSON.stringify({
      type: 'webauthn.create',
      challenge: options.challenge,
      origin,
      crossOrigin: false,
    }))

    const cosePublicKey = await this.cosePublicKey()
    const publicKey = change.key?.(cosePublicKey) ?? cosePublicKey

    // The relying party's hash, the flags (user present and verified, with
    // attested credential data), the count, then the AAGUID (none), the
    // credential ID and its public key.
    const authData = new Uint8Array([
      ...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(options.rp.id))),
      0x01 | 0x04 | 0x40,
      0, 0, 0, 0,
      ...new Uint8Array(16),
      this.rawId.length >> 8, this.rawId.length & 0xff,
      ...this.rawId,
      ...publicKey,
    ])

    const object = cbor.map([
      [cbor.text('fmt'), cbor.text('none')],
      [cbor.text('attStmt'), cbor.map([])],
      [cbor.text('authData'), cbor.bytes(authData)],
    ])
    const attestationObject = change.attestationObject?.(object) ?? object

    this.userHandle = options.user.id

    return {
      id: this.id,
      rawId: this.id,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSON: base64url(clientData),
        attestationObject: base64url(attestationObject),
        transports: ['internal', 'hybrid'],
      },
      clientExtensionResults: {},
    }
  }

  /**
   * Answer navigator.credentials.get() for these options: the JSON a
   * browser's PublicKeyCredential.toJSON() gives, which is what a frontend
   * posts as `credential`.
   */
  async assert(options: { challenge: string, rpId: string }, origin: string = webauthnOrigin()): Promise<Record<string, any>> {
    const clientData = new TextEncoder().encode(JSON.stringify({
      type: 'webauthn.get',
      challenge: options.challenge,
      origin,
      crossOrigin: false,
    }))

    // The relying party's hash, then flags (user present and verified),
    // then the signature count.
    const authData = new Uint8Array(37)
    authData.set(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(options.rpId))), 0)
    authData[32] = 0x01 | 0x04
    new DataView(authData.buffer).setUint32(33, ++this.counter)

    const signed = new Uint8Array([...authData, ...new Uint8Array(await crypto.subtle.digest('SHA-256', clientData))])

    return {
      id: this.id,
      rawId: this.id,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSON: base64url(clientData),
        authenticatorData: base64url(authData),
        signature: base64url(await this.sign(signed)),
        userHandle: this.userHandle,
      },
      clientExtensionResults: {},
    }
  }

  /**
   * The public key as COSE. P-256: its type (EC2), algorithm (ES256),
   * curve (P-256), then x and y. ML-DSA: its type (AKP, 7), algorithm,
   * then the raw public key as `pub` (-1).
   */
  protected async cosePublicKey(): Promise<Uint8Array> {
    if (this.algorithm === 'ES256') {
      const { x, y } = await crypto.subtle.exportKey('jwk', this.keys.publicKey)

      return new Uint8Array([
        0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01,
        0x21, 0x58, 0x20, ...Buffer.from(x!, 'base64url'),
        0x22, 0x58, 0x20, ...Buffer.from(y!, 'base64url'),
      ])
    }

    // The key as FIPS 204 encodes it (1312, 1952 or 2592 bytes), not SPKI.
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw-public' as any, this.keys.publicKey) as ArrayBuffer)

    return new Uint8Array([
      ...cbor.head(5, 3),
      0x01, 0x07,
      0x03, ...cbor.negative(ML_DSA_COSE[this.algorithm]),
      0x20, ...cbor.bytes(raw),
    ])
  }

  /**
   * Sign as WebAuthn sends it: ES256 DER encoded, ML-DSA as FIPS 204's
   * signature, pure and with an empty context.
   */
  protected async sign(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
    if (this.algorithm === 'ES256') {
      return der(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.keys.privateKey, data)))
    }

    return new Uint8Array(await crypto.subtle.sign({ name: this.algorithm }, this.keys.privateKey, data))
  }
}

/**
 * The little of CBOR an attestation object needs: text and byte strings,
 * small negative integers, and maps of them.
 */
const cbor = {
  head(major: number, length: number): number[] {
    if (length < 24) {
      return [(major << 5) | length]
    }

    if (length < 0x100) {
      return [(major << 5) | 24, length]
    }

    return [(major << 5) | 25, length >> 8, length & 0xff]
  },

  negative(value: number): number[] {
    return cbor.head(1, -1 - value)
  },

  text(value: string): Uint8Array {
    const bytes = new TextEncoder().encode(value)

    return new Uint8Array([...cbor.head(3, bytes.length), ...bytes])
  },

  bytes(value: Uint8Array): Uint8Array {
    return new Uint8Array([...cbor.head(2, value.length), ...value])
  },

  map(entries: [Uint8Array, Uint8Array][]): Uint8Array {
    return new Uint8Array([...cbor.head(5, entries.length), ...entries.flatMap(([key, value]) => [...key, ...value])])
  },
}

export function base64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url')
}

/**
 * WebCrypto signs ECDSA as r and s side by side. WebAuthn sends it DER
 * encoded, as a SEQUENCE of two INTEGERs.
 */
function der(raw: Uint8Array): Uint8Array {
  const integer = (bytes: Uint8Array) => {
    let start = 0

    while (start < bytes.length - 1 && bytes[start] === 0) {
      start++
    }

    const trimmed = bytes.slice(start)
    // A leading zero keeps a high first bit from reading as negative.
    const value = trimmed[0] & 0x80 ? new Uint8Array([0, ...trimmed]) : trimmed

    return [0x02, value.length, ...value]
  }

  const body = [...integer(raw.slice(0, 32)), ...integer(raw.slice(32))]

  return new Uint8Array([0x30, body.length, ...body])
}
