import { baseUrl } from './config'

/**
 * The contract app's test hooks, under /_keyring-test. They set up what a
 * test needs and are no part of Keyring's contract themselves. Every
 * implementation's contract app serves them as contract/README.md says.
 */
async function hook<T>(path: string, body: Record<string, unknown>, status = 201): Promise<T> {
  const response = await fetch(`${baseUrl()}/_keyring-test${path}`, {
    method: 'POST',
    headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })

  if (response.status !== status) {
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

/**
 * When an authenticator a hook adds was added: now, or `addedDaysAgo`
 * days ago, so a test can give the account one it has had long enough to
 * be established (7 days).
 */
export interface Added {
  addedDaysAgo?: number
}

/** Give the user a confirmed authenticator app. */
export function addTotp(user: User, added: Added = {}): Promise<TotpSecret> {
  return hook<TotpSecret>('/totp', { email: user.email, ...added })
}

/** Give the user a set of recovery codes. */
export async function addRecoveryCodes(user: User, added: Added = {}): Promise<string[]> {
  return (await hook<{ codes: string[] }>('/recovery-codes', { email: user.email, ...added })).codes
}

/**
 * Register a passkey for the user from its credential ID (base64url) and
 * P-256 public key (a JWK). Answers with the user handle (base64url) the
 * key sends back when it signs.
 */
export async function addPasskey(user: User, credentialId: string, publicKey: JsonWebKey, added: Added = {}): Promise<string> {
  return (await hook<{ userHandle: string }>('/passkeys', { email: user.email, credentialId, publicKey, ...added })).userHandle
}

/** One row of the security log, as `keyring_events` holds it. */
export interface LoggedEvent {
  type: string
  severity: 'info' | 'notice' | 'warning' | 'critical'
  factor: string | null
  device_id: string | null
  ip: string | null
  user_agent: string | null
  request_id: string | null
  meta: Record<string, unknown> | null
  seen_at: string | null
  created_at: string
}

/** The user's security log, oldest first. */
export async function securityLog(user: User): Promise<LoggedEvent[]> {
  return (await hook<{ events: LoggedEvent[] }>('/security-log', { email: user.email }, 200)).events
}

/** One email, as the contract app's mailer kept it. */
export interface SentMail {
  subject: string
  text: string | null
  html: string | null
}

/**
 * The email sent to an address, oldest first. The address needn't have an
 * account. Some email goes out after the answer, so this waits up to two
 * seconds for there to be at least `count`.
 */
export async function mailTo(email: string, count = 1): Promise<SentMail[]> {
  let mail: SentMail[] = []

  for (let attempt = 0; attempt < 40; attempt++) {
    mail = (await hook<{ mail: SentMail[] }>('/mail', { email }, 200)).mail

    if (mail.length >= count) {
      break
    }

    await Bun.sleep(50)
  }

  return mail
}

/**
 * The first link in an email that starts with `path` on the server, such as
 * `/reset-password/`, as a path and query the suite can request.
 */
export function linkIn(mail: SentMail, path: string): string | null {
  const body = `${mail.text ?? ''}\n${mail.html ?? ''}`
  const base = baseUrl().replace(/\/$/, '')

  for (const match of body.matchAll(/https?:\/\/[^\s"'<>)\]]+/g)) {
    const url = new URL(match[0].replaceAll('&amp;', '&'))

    if (url.origin === new URL(base).origin && url.pathname.startsWith(path)) {
      return url.pathname + url.search
    }
  }

  return null
}

/**
 * The newest link starting with `path` in the email sent to an address,
 * waiting up to two seconds for one to arrive.
 */
export async function latestLinkTo(email: string, path: string): Promise<string | null> {
  for (let attempt = 0; attempt < 40; attempt++) {
    const mail = (await hook<{ mail: SentMail[] }>('/mail', { email }, 200)).mail
    const links = mail.map(sent => linkIn(sent, path)).filter(link => link !== null)

    if (links.length > 0) {
      return links[links.length - 1]!
    }

    await Bun.sleep(50)
  }

  return null
}

/**
 * Hold the user until they choose a new password, as
 * `Keyring::requirePasswordChange()` does. Answers whether they're held.
 */
export async function requirePasswordChange(user: User, reason?: string): Promise<boolean> {
  return (await hook<{ held: boolean }>('/password-hold', { email: user.email, reason })).held
}
