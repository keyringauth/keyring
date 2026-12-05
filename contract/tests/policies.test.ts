import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, signedIn, signInWithPassword } from '../src/flows'
import { addTotp, createUser, type User } from '../src/hooks'

// What an application decides for itself, as the contract app sets it up:
// a policy closure that only users with certain names notice ("Trusting"
// signs in with the password alone on a device they trust, and "Wary" with
// the password alone unless the new_device signal found something), a
// pipeline step of its own that refuses anyone whose name starts with
// "Blocked", a rule that never lets anyone whose name starts with
// "Banished" sign in, and routes of its own behind the assurance middleware:
// /contract/aal2 behind keyring:aal2, and /contract/aal2-device-bound
// behind keyring:aal2,device-bound, each answering { "reached": true }.

const SIGNALS = 'X-Keyring-Test-Signals'

/** Sign in with the password and the authenticator app, with `extra` sent with the code. */
async function signInWithCode(browser: Browser, user: User, secret: string, extra: Record<string, unknown> = {}) {
  expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)

  const answer = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret), ...extra })

  expect(answer.status).toBe(200)
}

/** A "Trusting" user with an authenticator app, signed in on a browser they trust, then signed out. */
async function trustingUser(): Promise<{ user: User, browser: Browser }> {
  const user = await createUser({ name: 'Trusting Tess' })
  const { secret } = await addTotp(user)
  const browser = new Browser()

  await signInWithCode(browser, user, secret, { trust: true })
  expect((await browser.post('/logout')).status).toBe(204)

  return { user, browser }
}

describe('a policy closure', () => {
  test('can let a device the user trusts sign in with the password alone', async () => {
    const { user, browser } = await trustingUser()

    await signInWithPassword(browser, user)
  })

  test('is asked about the device each time, so another browser still needs the second factor', async () => {
    const { user } = await trustingUser()

    expect((await new Browser().post('/login', { email: user.email, password: user.password })).status).toBe(202)
  })

  test('gives no discount to someone it doesn\'t pick out', async () => {
    const user = await createUser({ name: 'Taylor' })
    const { secret } = await addTotp(user)
    const browser = new Browser()
    await signInWithCode(browser, user, secret, { trust: true })
    expect((await browser.post('/logout')).status).toBe(204)

    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
  })

  test('can read what the risk signals found', async () => {
    const user = await createUser({ name: 'Wary Will' })
    await addTotp(user)

    await signInWithPassword(new Browser(), user)

    const risky = await new Browser().post('/login', { email: user.email, password: user.password }, { [SIGNALS]: 'new_device' })
    expect(risky.status).toBe(202)
    expect(risky.body.status).toBe('challenge')
  })
})

describe('a pipeline step of the application\'s own', () => {
  test('refuses a right password as a wrong one', async () => {
    const user = await createUser({ name: 'Blocked Bea' })
    const browser = new Browser()

    const answer = await browser.post('/login', { email: user.email, password: user.password })

    expect(answer.status).toBe(422)
    expect(answer.body.errors.email).toEqual(['These credentials do not match our records.'])
    expect(await signedIn(browser)).toBe(false)
  })

  test('leaves everyone else alone', async () => {
    await signInWithPassword(new Browser(), await createUser({ name: 'Unblocked Una' }))
  })
})

describe('who the application lets sign in', () => {
  test('an account it keeps out is answered as a wrong password is', async () => {
    const user = await createUser({ name: 'Banished Ben' })
    const browser = new Browser()

    const answer = await browser.post('/login', { email: user.email, password: user.password })
    const wrong = await new Browser().post('/login', { email: user.email, password: 'not the password' })

    expect(answer.status).toBe(422)
    expect(answer.body).toEqual(wrong.body)
    expect(await signedIn(browser)).toBe(false)
  })

  test('everyone else signs in', async () => {
    await signInWithPassword(new Browser(), await createUser({ name: 'Welcome Wanda' }))
  })
})

describe('the assurance middleware on the application\'s own routes', () => {
  test('turns a guest away', async () => {
    expect((await new Browser().get('/contract/aal2')).status).toBe(401)
  })

  test('lets a session that proved two factors through', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const browser = new Browser()
    await signInWithCode(browser, user, secret)

    const answer = await browser.get('/contract/aal2')

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ reached: true })
  })

  test('sends a user without a second factor to enroll', async () => {
    const browser = new Browser()
    await signInWithPassword(browser, await createUser())

    const answer = await browser.get('/contract/aal2')

    expect(answer.status).toBe(403)
    expect(answer.body.status).toBe('enroll-first')
  })

  test('asks a user who signed in with less to confirm', async () => {
    const { user, browser } = await trustingUser()
    await signInWithPassword(browser, user)

    const answer = await browser.get('/contract/aal2')

    expect(answer.status).toBe(423)
    expect(answer.body).toMatchObject({ page: 'confirm' })
  })

  test('asks more of the level by name, sending a user without a key that stays on its device to enroll', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const browser = new Browser()
    await signInWithCode(browser, user, secret)

    const answer = await browser.get('/contract/aal2-device-bound')

    expect(answer.status).toBe(403)
    expect(answer.body.status).toBe('enroll-first')
  })
})
