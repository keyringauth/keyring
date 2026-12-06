import { describe, expect, test } from 'bun:test'
import { Browser, cookiesOnly } from '../src/browser'
import { codeFor, signedIn } from '../src/flows'
import { addTotp, securityLog, type User } from '../src/hooks'
import { type Account, signIn } from '../src/idp'

// Signing in from routes of the app's own: the contract app's sign-up
// routes, after docs/sso.md's "Signing Up With a Provider", which create an
// account for someone new and sign them in with what creating it proved
// (SignIn::as(), sign_in::as_user()), and sign anyone who signed up already
// in through Keyring's pipeline (Keyring::attempt(), sign_in::attempt()),
// with the policy, risk and "remember me" as Keyring's own routes have them.

const SIGNALS = 'X-Keyring-Test-Signals'
// Cloudflare's location headers come through the contract app's trusted
// proxy, on 127.0.0.1, which says so with X-Forwarded-For: a locator only
// believes them from a trusted proxy.
const PROXY = { 'X-Forwarded-For': '127.0.0.1' }
const LONDON = { ...PROXY, 'CF-IPCountry': 'GB', 'CF-IPCity': 'London', 'CF-IPLatitude': '51.5072', 'CF-IPLongitude': '-0.1276' }
const NEW_YORK = { ...PROXY, 'CF-IPCountry': 'US', 'CF-IPCity': 'New York', 'CF-IPLatitude': '40.7128', 'CF-IPLongitude': '-74.0060' }

let accounts = 0

/** An account at the provider nobody has used yet. */
function account(): Account & { email: string } {
  const subject = `sign-up-${Date.now()}-${++accounts}`

  return { subject, email: `${subject}@idp.test` }
}

/** Through the app's sign-up routes as the account, sending these headers to its callback. */
async function signUp(browser: Browser, as: Account, query = '', headers: Record<string, string> = {}) {
  const started = await browser.get(`/contract/sign-up${query}`)

  expect(started.status).toBe(200)

  return browser.get(signIn(started.body.url, { ...as, clock: browser.clock }), headers)
}

/** The user the account signed up as, for the hooks. */
function userOf(as: { email: string }): User {
  return { id: 0, email: as.email, password: '' }
}

describe('signing in from routes of the app\'s own', () => {
  test('a new account is signed in with what creating it proved', async () => {
    const at = account()
    const browser = new Browser()

    const answer = await signUp(browser, at)

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'signed-up', user: expect.any(Number) })
    expect(await signedIn(browser)).toBe(true)

    const signedInEvents = (await securityLog(userOf(at))).filter(event => event.type === 'signed_in')
    expect(signedInEvents).toHaveLength(1)
    expect(signedInEvents[0]?.meta).toEqual({ factors: ['sso'] })

    // Its sign up counts as a fresh verification: it can add a sign-in
    // method straight away, without confirming it's them.
    const adding = await browser.post('/user/authenticators/totp')
    expect(adding.status).toBe(200)
    expect(adding.body.status).toBe('enrollment-started')
  })

  test('someone who signed up already signs in through the pipeline', async () => {
    const at = account()
    await signUp(new Browser(), at)
    const browser = new Browser()

    const answer = await signUp(browser, at)

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'authenticated', redirect: expect.any(String), alerts: [] })
    expect(await signedIn(browser)).toBe(true)

    const signedInEvents = (await securityLog(userOf(at))).filter(event => event.type === 'signed_in')
    expect(signedInEvents).toHaveLength(2)
    expect(signedInEvents[1]?.meta).toEqual({ factors: ['sso'] })
  })

  test('a user with a second factor is still asked for it', async () => {
    const at = account()
    await signUp(new Browser(), at)
    // Had long enough to be established: an account with no password
    // counts on a new one only once it is.
    const { secret } = await addTotp(userOf(at), { addedDaysAgo: 30 })
    const browser = new Browser()

    const answer = await signUp(browser, at)

    expect(answer.status).toBe(202)
    expect(answer.body).toEqual({ status: 'challenge', page: 'challenge', redirect: expect.any(String) })
    expect(await signedIn(browser)).toBe(false)

    const done = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })
    expect(done.status).toBe(200)
    expect(done.body.status).toBe('authenticated')
    expect(await signedIn(browser)).toBe(true)
  })

  test('a critical risk refuses it as a wrong password', async () => {
    const at = account()
    const first = new Browser()
    expect((await signUp(first, at, '', LONDON)).status).toBe(200)

    const second = new Browser()
    const answer = await signUp(second, at, '', { ...NEW_YORK, [SIGNALS]: 'impossible_travel,new_country' })

    expect(answer.status).toBe(422)
    expect(answer.body.errors.email).toEqual(['These credentials do not match our records.'])
    expect(await signedIn(second)).toBe(false)
    expect(await signedIn(first)).toBe(true)

    const events = await securityLog(userOf(at))
    expect(events.filter(event => event.type.startsWith('risk_')).map(event => event.type)).toEqual(['risk_denied'])
  })

  // Over a bearer token "remember me" sets no cookie (bearer-tokens.test.ts).
  test.if(cookiesOnly)('remember me carries on either way', async () => {
    const at = account()
    const signingUp = new Browser()
    expect((await signUp(signingUp, at, '?remember=1')).status).toBe(200)

    const browser = new Browser()
    expect((await signUp(browser, at, '?remember=1')).status).toBe(200)

    for (const remembered of [signingUp, browser]) {
      expect(remembered.cookies.has('remembered_session')).toBe(true)
      const listed = await remembered.get('/user/sessions')
      expect(listed.body.sessions.find((session: any) => session.current).remembered).toBe(true)
    }

    const forgetful = new Browser()
    expect((await signUp(forgetful, at)).status).toBe(200)
    expect(forgetful.cookies.has('remembered_session')).toBe(false)
  })
})
