/**
 * WebAuthn in the browser: turn Keyring's JSON options into what
 * navigator.credentials expects, and the result back into JSON.
 */

type Json = Record<string, any>

export function supportsWebAuthn(): boolean {
  return typeof window !== 'undefined'
    && window.isSecureContext !== false
    && 'PublicKeyCredential' in window
    && typeof navigator !== 'undefined'
    && typeof navigator.credentials?.get === 'function'
}

/**
 * Whether the browser can offer passkeys in the email field's autofill.
 */
export async function supportsAutofill(): Promise<boolean> {
  if (!supportsWebAuthn() || typeof PublicKeyCredential.isConditionalMediationAvailable !== 'function') {
    return false
  }

  try {
    return Boolean(await PublicKeyCredential.isConditionalMediationAvailable())
  } catch {
    return false
  }
}

/**
 * Run navigator.credentials.create() with options from enrollment.
 */
export async function createCredential(options: Json, { signal }: { signal?: AbortSignal } = {}): Promise<Json> {
  ensureSupported()

  const publicKey = typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function'
    ? PublicKeyCredential.parseCreationOptionsFromJSON(options as PublicKeyCredentialCreationOptionsJSON)
    : {
        ...options,
        challenge: fromBase64Url(options.challenge),
        user: { ...options.user, id: fromBase64Url(options.user.id) },
        excludeCredentials: (options.excludeCredentials ?? []).map(descriptor),
      } as PublicKeyCredentialCreationOptions

  return toJson(await navigator.credentials.create({ publicKey, ...(signal && { signal }) }))
}

/**
 * Run navigator.credentials.get() with options from a challenge or login.
 * Pass `autofill: true` to show passkeys in the browser's autofill instead
 * of a modal (the input needs autocomplete="username webauthn").
 */
export async function getCredential(options: Json, { autofill = false, signal }: { autofill?: boolean, signal?: AbortSignal } = {}): Promise<Json> {
  ensureSupported()

  // Conditional mediation waits passively in the background; omitting timeout
  // avoids browser extensions (such as 1Password) timing out and falling back
  // to an unsolicited modal prompt while the user sits on the login page.
  const requestOptions = autofill && 'timeout' in options
    ? Object.fromEntries(Object.entries(options).filter(([key]) => key !== 'timeout'))
    : options

  const publicKey = typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function'
    ? PublicKeyCredential.parseRequestOptionsFromJSON(requestOptions as PublicKeyCredentialRequestOptionsJSON)
    : {
        ...requestOptions,
        challenge: fromBase64Url(requestOptions.challenge),
        allowCredentials: (requestOptions.allowCredentials ?? []).map(descriptor),
      } as PublicKeyCredentialRequestOptions

  return toJson(await navigator.credentials.get({
    publicKey,
    ...(autofill && { mediation: 'conditional' as const }),
    ...(signal && { signal }),
  }))
}

/**
 * The user closed the prompt, or a newer request replaced this one. Browsers
 * report a closed prompt and a timeout as NotAllowedError, which is also what
 * they throw when WebAuthn isn't allowed at all (a cross-origin iframe without
 * the publickey-credentials permission, or no user gesture in Safari), so
 * check those first if a prompt never appears. Password manager extensions
 * may throw plain Errors or cross-realm objects with these names rather than
 * a DOMException from this window.
 */
export function isAbort(error: unknown): boolean {
  const name = typeof error === 'object' && error !== null && 'name' in error ? (error as { name: unknown }).name : null

  return name === 'AbortError' || name === 'NotAllowedError'
}

function ensureSupported(): void {
  if (!supportsWebAuthn()) {
    throw new Error('This browser does not support passkeys or security keys.')
  }
}

function isPublicKeyCredential(credential: unknown): credential is PublicKeyCredential {
  if (typeof credential !== 'object' || credential === null) {
    return false
  }

  if (typeof PublicKeyCredential !== 'undefined' && credential instanceof PublicKeyCredential) {
    return true
  }

  const candidate = credential as Record<string, unknown>

  return candidate.type === 'public-key'
    && typeof candidate.id === 'string'
    && typeof candidate.response === 'object'
    && candidate.response !== null
}

function safeRead<T>(read: () => T, fallback: T): T {
  try {
    return read()
  } catch {
    return fallback
  }
}

function toJson(credential: Credential | null): Json {
  if (!isPublicKeyCredential(credential)) {
    throw new Error('No passkey or security key was used.')
  }

  // Some password manager extensions return synthetic objects whose prototype
  // is PublicKeyCredential.prototype; calling the native WebIDL toJSON() on
  // them throws "Illegal invocation", so fall back to manual serialization.
  if (typeof credential.toJSON === 'function') {
    const serialized = safeRead(() => credential.toJSON() as Json | null, null)

    if (serialized && typeof serialized === 'object') {
      return serialized
    }
  }

  const response = credential.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse
  const attachment = safeRead(() => credential.authenticatorAttachment, null)
  const extensions = safeRead(() => credential.getClientExtensionResults(), {})

  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: attachment,
    clientExtensionResults: extensions,
    response: {
      clientDataJSON: toBase64Url(response.clientDataJSON),
      ...(response.attestationObject != null && {
        attestationObject: toBase64Url(response.attestationObject),
        transports: safeRead(() => response.getTransports?.() ?? [], []),
      }),
      ...(response.signature != null && {
        authenticatorData: toBase64Url(response.authenticatorData),
        signature: toBase64Url(response.signature),
        userHandle: response.userHandle && response.userHandle.byteLength > 0 ? toBase64Url(response.userHandle) : null,
      }),
    },
  }
}

function descriptor(credential: Json): PublicKeyCredentialDescriptor {
  return { ...credential, id: fromBase64Url(credential.id) } as PublicKeyCredentialDescriptor
}

export function toBase64Url(buffer: BufferSource): string {
  const bytes = ArrayBuffer.isView(buffer)
    ? new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength)
    : new Uint8Array(buffer)
  let binary = ''

  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192))
  }

  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function fromBase64Url(value: string): ArrayBuffer {
  const clean = value.replace(/\s+/g, '').replace(/=+$/, '')
  const base64 = clean.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(clean.length / 4) * 4, '=')

  return Uint8Array.from(atob(base64), c => c.charCodeAt(0)).buffer
}
