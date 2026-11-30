import { webauthnOrigin } from './config'
import { addPasskey, type User } from './hooks'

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

  /** A new passkey, registered for the user. */
  static async for(user: User): Promise<VirtualPasskey> {
    const passkey = await VirtualPasskey.create()
    const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', passkey.keys.publicKey)

    passkey.userHandle = await addPasskey(user, passkey.id, { kty, crv, x, y })

    return passkey
  }

  get id(): string {
    return base64url(this.rawId)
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
