import { expect } from 'bun:test'
import type { Answer, Browser } from './browser'
import { latestCodeTo, type User } from './hooks'
import { type Account, signIn } from './idp'
import type { VirtualPasskey } from './passkey'
import { totp } from './totp'

/**
 * A timestamp as the server writes it: RFC 3339, such as
 * 2026-01-02T03:04:05+00:00 or 2026-01-02T03:04:05.000000Z.
 */
export const RFC_3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/

/**
 * The name of the session cookie. Laravel names it after APP_NAME, and
 * nothing in the contract depends on the name, but the test that checks
 * its attributes needs to find it.
 */
export function sessionCookie(): string {
  return process.env.KEYRING_CONTRACT_SESSION_COOKIE ?? 'laravel_session'
}

/**
 * Expect the answer to refuse the request's CSRF token: Laravel answers
 * 419, and Laravel for Go and Laravel for Rust 403 with
 * `X-CSRF-Error: token-mismatch`. A 403 without it, such as a denied
 * ability, doesn't count.
 */
export function expectCsrfRefused(answer: Answer): void {
  if (answer.status !== 419) {
    expect({ status: answer.status, csrfError: answer.headers.get('X-CSRF-Error') }).toEqual({ status: 403, csrfError: 'token-mismatch' })
  }
}

/** Whether the browser is signed in, asked the way a frontend would. */
export async function signedIn(browser: Browser): Promise<boolean> {
  const answer = await browser.get('/user/sessions')

  expect([200, 401]).toContain(answer.status)

  return answer.status === 200
}

/** A TOTP code for the time on this browser's clock. */
export function codeFor(browser: Browser, secret: string): Promise<string> {
  return totp(secret, Date.now() / 1000 + browser.clock)
}

/** The "proof" of a change, signed by the passkey. */
export async function passkeyProof(here: Browser, key: VirtualPasskey, action: string, target: string) {
  const answer = await here.post('/user/authenticators/passkey/proof-options', { action, target })
  expect(answer.status).toBe(200)

  return { factor: 'passkey', credential: await key.assert(answer.body.options) }
}

/** Sign in with a password alone, for a user who needs nothing more. */
export async function signInWithPassword(browser: Browser, user: User): Promise<Answer> {
  const answer = await browser.post('/login', { email: user.email, password: user.password })

  expect(answer.status).toBe(200)
  expect(answer.body.status).toBe('authenticated')

  return answer
}

/**
 * What a client does with a 423: load the confirm page, answer the factor
 * it shows, and load it again while the answer is another 202, until it's
 * confirmed. Each factor is answered from what the test knows.
 */
export async function confirm(browser: Browser, proofs: { password?: string, totpSecret?: string }): Promise<Answer> {
  for (let step = 0; step < 5; step++) {
    const page = await browser.get('/confirm')

    expect(page.status).toBe(200)
    expect(page.body.page).toBe('confirm')

    const factor: string = page.body.props.factor
    let answer: Answer

    if (factor === 'password' && proofs.password !== undefined) {
      answer = await browser.post('/confirm/password', { password: proofs.password })
    } else if (factor === 'totp' && proofs.totpSecret !== undefined) {
      answer = await browser.post('/confirm/totp', { code: await codeFor(browser, proofs.totpSecret) })
    } else {
      throw new Error(`The confirm page asked for [${factor}], which this test has no proof for.`)
    }

    if (answer.status === 202) {
      expect(answer.body).toMatchObject({ status: 'challenge', page: 'confirm' })

      continue
    }

    return answer
  }

  throw new Error('Confirming took more steps than any requirement has factors.')
}

/**
 * Whether the suite runs against a contract app in passwordless mode
 * (`KEYRING_CONTRACT_MODE=passwordless`), with no password factor and
 * email sign-in on. The files in `tests/passwordless` run only there, and
 * every file outside a mode's directory only in the normal mode.
 */
export const passwordless = process.env.KEYRING_CONTRACT_MODE === 'passwordless'

/**
 * Whether the suite runs against a contract app in email sign-in mode
 * (`KEYRING_CONTRACT_MODE=email-sign-in`): the usual app, but with emailed
 * codes that sign in beside the password, in place of the step after it.
 * The files in `tests/email-sign-in` run only there.
 */
export const emailSignIn = process.env.KEYRING_CONTRACT_MODE === 'email-sign-in'

/**
 * Sign in with a code emailed to the address (`EmailCode::asSignIn()`):
 * ask for one, then type the newest one sent there. `count` is how many
 * codes the address will have been sent by then.
 */
export async function signInByEmail(browser: Browser, email: string, count = 1): Promise<Answer> {
  const sent = await browser.post('/login/email-code/send', { email })

  expect(sent.status).toBe(200)
  expect(sent.body).toEqual({ status: 'code-sent', message: expect.any(String) })

  return await browser.post('/login/email-code', { code: await latestCodeTo(email, count) })
}

/**
 * Sign up through the contract app's own sign-up routes (`GET
 * /contract/sign-up` and its callback) as the account at the fake identity
 * provider, sending these headers to the callback. Someone new gets an
 * account with no password, linked to the provider's, and signed in;
 * someone who signed up already signs in through Keyring's pipeline.
 */
export async function signUpWithProvider(browser: Browser, as: Account, query = '', headers: Record<string, string> = {}): Promise<Answer> {
  const started = await browser.get(`/contract/sign-up${query}`)

  expect(started.status).toBe(200)

  return browser.get(signIn(started.body.url, { ...as, clock: browser.clock }), headers)
}
