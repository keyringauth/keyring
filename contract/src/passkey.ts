import { webauthnOrigin } from './config'
import { type Added, addPasskey, type User } from './hooks'

/**
 * A software passkey: a P-256 key pair that answers
 * navigator.credentials.get() options the way a platform authenticator
 * does, with real ES256 signatures. It's registered through the passkeys
 * hook, so a test can sign in with it without running an enrollment.
 */
export class VirtualPasskey {
  counter = 0
  userHandle: string | null = null

  protected constructor(
    readonly rawId: Uint8Array<ArrayBuffer>,
    protected readonly keys: CryptoKeyPair,
  ) {}

  static async create(): Promise<VirtualPasskey> {
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair

    return new VirtualPasskey(crypto.getRandomValues(new Uint8Array(32)), keys)
  }

  /** A new passkey, registered for the user, now or `addedDaysAgo` days ago. */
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
   * on. The JSON is what PublicKeyCredential.toJSON() gives.
   */
  async attest(options: { challenge: string, rp: { id: string }, user: { id: string } }, origin: string = webauthnOrigin()): Promise<Record<string, any>> {
    const clientData = new TextEncoder().encode(JSON.stringify({
      type: 'webauthn.create',
      challenge: options.challenge,
      origin,
      crossOrigin: false,
    }))

    const { x, y } = await crypto.subtle.exportKey('jwk', this.keys.publicKey)
    // A P-256 key as COSE: its type (EC2), algorithm (ES256), curve
    // (P-256), then x and y.
    const publicKey = new Uint8Array([
      0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01,
      0x21, 0x58, 0x20, ...Buffer.from(x!, 'base64url'),
      0x22, 0x58, 0x20, ...Buffer.from(y!, 'base64url'),
    ])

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

    const attestationObject = cbor.map([
      [cbor.text('fmt'), cbor.text('none')],
      [cbor.text('attStmt'), cbor.map([])],
      [cbor.text('authData'), cbor.bytes(authData)],
    ])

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
    const signature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.keys.privateKey, signed))

    return {
      id: this.id,
      rawId: this.id,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSON: base64url(clientData),
        authenticatorData: base64url(authData),
        signature: base64url(der(signature)),
        userHandle: this.userHandle,
      },
      clientExtensionResults: {},
    }
  }
}

/**
 * The little of CBOR an attestation object needs: text and byte strings,
 * and maps of them.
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
