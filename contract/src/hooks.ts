import { baseUrl } from './config'

/**
 * The contract app's test hooks, under /_keyring-test. They set up what a
 * test needs and are no part of Keyring's contract themselves. Every
 * implementation's contract app serves them as contract/README.md says.
 */
async function hook<T>(path: string, body: Record<string, unknown>): Promise<T> {
  const response = await fetch(`${baseUrl()}/_keyring-test${path}`, {
    method: 'POST',
    headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })

  if (response.status !== 201) {
    throw new Error(`The ${path} hook answered ${response.status}: ${await response.text()}`)
  }

  return await response.json() as T
}

export interface User {
  email: string
  password: string
}

/**
 * A new user with a verified address, who signs in with a password. Each
 * test makes its own, so nothing needs resetting between them.
 */
export function createUser(attributes: { email?: string, password?: string, name?: string } = {}): Promise<User> {
  return hook<User>('/users', attributes)
}

export interface TotpSecret {
  secret: string
  algorithm: 'SHA1'
  digits: number
  period: number
}

/** Give the user a confirmed authenticator app. */
export function addTotp(user: User): Promise<TotpSecret> {
  return hook<TotpSecret>('/totp', { email: user.email })
}

/** Give the user a set of recovery codes. */
export async function addRecoveryCodes(user: User): Promise<string[]> {
  return (await hook<{ codes: string[] }>('/recovery-codes', { email: user.email })).codes
}

/**
 * Register a passkey for the user from its credential ID (base64url) and
 * P-256 public key (a JWK). Answers with the user handle (base64url) the
 * key sends back when it signs.
 */
export async function addPasskey(user: User, credentialId: string, publicKey: JsonWebKey): Promise<string> {
  return (await hook<{ userHandle: string }>('/passkeys', { email: user.email, credentialId, publicKey })).userHandle
}
