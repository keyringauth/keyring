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
  /** The user's ID, as a route like `/impersonate/{user}` takes it. */
  id: number
  email: string
  /** Null from a contract app in passwordless mode, whose users have none. */
  password: string
}

/**
 * A new user with a verified address, who signs in with a password, or in
 * passwordless mode (`KEYRING_CONTRACT_MODE=passwordless`) one with no
 * password. Each test makes its own, so nothing needs resetting between
 * them.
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

/**
 * Give the user an emailed code as a sign-in method, confirmed, or with
 * `unconfirmed` a row left unconfirmed, as an app's own code might leave
 * one. Answers its authenticator's ID.
 */
export async function addEmailCode(user: User, added: Added & { unconfirmed?: boolean } = {}): Promise<string> {
  return (await hook<{ id: string }>('/email-code', { email: user.email, ...added })).id
}

/**
 * Give the user an authenticator of a factor the contract app doesn't
 * register ("legacy"), as another app sharing the database might store.
 * Answers its authenticator's ID.
 */
export async function addUnregisteredFactor(user: User, added: Added & { unconfirmed?: boolean } = {}): Promise<string> {
  return (await hook<{ id: string }>('/unregistered-factor', { email: user.email, ...added })).id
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
export async function securityLog(user: Pick<User, 'email'> & Partial<User>): Promise<LoggedEvent[]> {
  return (await hook<{ events: LoggedEvent[] }>('/security-log', { email: user.email }, 200)).events
}

/** One of the user's records in `keyring_sessions`, with the sweep's notes. */
export interface SessionRecord {
  ended: boolean
  end_reason: string | null
  announced: boolean
  announce_attempts: number
}

/** The user's session records that weren't replaced, oldest first. */
export async function sessionRecords(user: Pick<User, 'email'> & Partial<User>): Promise<SessionRecord[]> {
  return (await hook<{ records: SessionRecord[] }>('/session-records', { email: user.email }, 200)).records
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

/**
 * Give the user a new name. The contract apps' own rules go by it: who may
 * sign in, who may have a password (not someone whose name starts with
 * `Keyless`), and the policy, so renaming turns them on and off.
 */
export async function rename(user: Pick<User, 'email'>, name: string): Promise<void> {
  await hook<{ name: string }>('/name', { email: user.email, name })
}

/**
 * Have support change the account in one request, with the calls the
 * version has for an app's own tools: take every sign-in method off, or
 * those of one factor, and then set a password without the one there was.
 * Answers that password, or null.
 */
export async function support(user: Pick<User, 'email'>, does: { removes?: 'all' | string, setsPassword?: boolean }): Promise<string | null> {
  return (await hook<{ password: string | null }>('/support', { email: user.email, ...does })).password
}

/**
 * A one-time token for the app's own `partner` factor, naming the user:
 * good for one sign in at `POST /login/partner`, within ten minutes.
 */
export async function partnerToken(user: Pick<User, 'email'>): Promise<string> {
  return (await hook<{ token: string }>('/partner-token', { email: user.email })).token
}

/** The subject of the email an emailed code arrives in. */
export const CODE_SUBJECT = 'Your verification code'

/**
 * The code in a verification code email: the digits after "code is" in its
 * text body or its HTML one, as `Your verification code is 12345678`.
 */
export function codeIn(mail: SentMail): string | null {
  const match = (mail.text ?? '').match(/code is (\d+)/)
    ?? (mail.html ?? '').match(/code is (\d+)/)

  return match ? match[1]! : null
}

/**
 * The emailed codes sent to an address, oldest first, waiting up to two
 * seconds for there to be at least `count`.
 */
export async function codesTo(email: string, count = 1): Promise<string[]> {
  let codes: string[] = []

  for (let attempt = 0; attempt < 40; attempt++) {
    const mail = (await hook<{ mail: SentMail[] }>('/mail', { email }, 200)).mail
    codes = mail.filter(sent => sent.subject === CODE_SUBJECT).map(codeIn).filter(code => code !== null)

    if (codes.length >= count) {
      break
    }

    await Bun.sleep(50)
  }

  return codes
}

/**
 * The newest emailed code sent to an address, once there are at least
 * `count`.
 */
export async function latestCodeTo(email: string, count = 1): Promise<string> {
  const codes = await codesTo(email, count)

  if (codes.length < count) {
    throw new Error(`Expected ${count} emailed codes to ${email}, but ${codes.length} arrived.`)
  }

  return codes[codes.length - 1]!
}
