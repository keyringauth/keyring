import { describe, expect, test } from 'bun:test'
import { type Answer, Browser } from '../src/browser'
import { codeFor, sessionCookie, signedIn } from '../src/flows'
import { createUser, securityLog, type User } from '../src/hooks'

// "Remember me". Laravel's remember cookie signs a browser back in once its
// session is gone, and Keyring's remembered_session cookie names the
// session it was ticked for, so only that session comes back, on a new
// record, once. The cookies used a second time, from another browser, end
// the session for both.

/** Keyring's cookie, over plain HTTP as the suite runs. */
const REMEMBERED = 'remembered_session'

async function rememberMe(browser: Browser, user: User) {
  const answer = await browser.post('/login', { email: user.email, password: user.password, remember: true })

  expect(answer.status).toBe(200)
}

/** The browser's session cookie is gone, as when it ran out. */
function loseTheSession(browser: Browser): Browser {
  browser.cookies.delete(sessionCookie())

  return browser
}

async function sessions(browser: Browser): Promise<any[]> {
  const answer = await browser.get('/user/sessions')

  expect(answer.status).toBe(200)

  return answer.body.sessions
}

describe('remember me', () => {
  test('ticking it ties a cookie to the session', async () => {
    const user = await createUser()
    const browser = new Browser()

    await rememberMe(browser, user)

    const cookie = browser.cookies.get(REMEMBERED)
    expect(cookie).toBeDefined()
    expect(cookie!.httpOnly).toBe(true)
    expect(cookie!.sameSite).toBe('lax')
    const [session] = await sessions(browser)
    expect(session.remembered).toBe(true)
  })

  test('without it there is no cookie, and a lost session is signed out', async () => {
    const user = await createUser()
    const browser = new Browser()

    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(200)

    expect(browser.cookies.has(REMEMBERED)).toBe(false)
    expect(await signedIn(loseTheSession(browser))).toBe(false)
  })

  test('the session comes back, the same one, with a new cookie', async () => {
    const user = await createUser()
    const browser = new Browser()
    await rememberMe(browser, user)
    const before = browser.cookies.get(REMEMBERED)!.value
    const [session] = await sessions(browser)

    expect(await signedIn(loseTheSession(browser))).toBe(true)

    const listed = await sessions(browser)
    expect(listed).toHaveLength(1)
    expect(listed[0].id).toBe(session.id)
    expect(listed[0].remembered).toBe(true)
    expect(browser.cookies.get(REMEMBERED)!.value).not.toBe(before)
    expect((await securityLog(user)).map(event => event.type)).toContain('session_resumed')
  })

  test('the cookies used again from another browser end the session for both', async () => {
    const user = await createUser()
    const owner = new Browser()
    await rememberMe(owner, user)
    const copy = owner.copy('KeyringContract/1.0 (Somewhere else)')

    expect(await signedIn(loseTheSession(owner))).toBe(true)

    expect(await signedIn(loseTheSession(copy))).toBe(false)
    expect(await signedIn(owner)).toBe(false)
    expect((await securityLog(user)).map(event => event.type)).toContain('remember_me_reused')
  })

  test('a session signed out elsewhere isn\'t brought back', async () => {
    const user = await createUser()
    const remembered = new Browser()
    await rememberMe(remembered, user)
    const other = new Browser()
    expect((await other.post('/login', { email: user.email, password: user.password })).status).toBe(200)

    const handle = (await sessions(other)).find(session => !session.current).id
    expect((await other.delete(`/user/sessions/${handle}`)).status).toBe(200)

    expect(await signedIn(loseTheSession(remembered))).toBe(false)
  })

  // What gives the account a new remember token or password outdates every
  // framework remember cookie it has.
  const changing = (user: User, others: boolean) => (browser: Browser) => browser.put('/user/password', {
    current_password: user.password,
    password: 'a brand new contract password',
    password_confirmation: 'a brand new contract password',
    sign_out_others: others,
  })
  const outdating: [string, (user: User) => (browser: Browser) => Promise<Answer>][] = [
    ['changing the password', user => changing(user, true)],
    ['changing the password with sign_out_others off', user => changing(user, false)],
    ['signing out everywhere else', () => browser => browser.delete('/user/sessions')],
    ['signing out everywhere else while adding a sign-in method', user => async browser => {
      const begun = await browser.post('/user/authenticators/totp', { password: user.password })

      return await browser.post('/user/authenticators/totp/confirm', { code: await codeFor(browser, begun.body.enrollment.secret), sign_out_others: true })
    }],
    ['signing out another device', () => async browser => {
      const { devices } = (await browser.get('/user/devices')).body

      return browser.delete(`/user/devices/${devices.find((device: any) => !device.current).id}`)
    }],
  ]

  for (const [what, change] of outdating) {
    test(`${what} keeps this browser remembered, and no other`, async () => {
      const user = await createUser()
      const other = new Browser(undefined, 'KeyringContract/1.0 (Other)')
      await rememberMe(other, user)
      const browser = new Browser()
      await rememberMe(browser, user)

      expect((await change(user)(browser)).status).toBe(200)

      expect(await signedIn(loseTheSession(other))).toBe(false)
      expect(await signedIn(loseTheSession(browser))).toBe(true)
    })

    test(`${what} remembers no browser that wasn't`, async () => {
      const user = await createUser()
      await rememberMe(new Browser(undefined, 'KeyringContract/1.0 (Other)'), user)
      const browser = new Browser()
      expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(200)

      const answer = await change(user)(browser)

      expect(answer.status).toBe(200)
      expect(Object.keys(answer.set).filter(name => name.includes('remember'))).toEqual([])
      expect(await signedIn(loseTheSession(browser))).toBe(false)
    })
  }

  test('a cookie for the old password cannot be renewed on a live session', async () => {
    const user = await createUser()
    const browser = new Browser()
    await rememberMe(browser, user)
    const guard = [...browser.cookies].find(([name]) => name.startsWith('remember_'))
    if (!guard) {
      throw new Error('The guard did not issue a remember cookie')
    }

    expect((await changing(user, false)(browser)).status).toBe(200)
    browser.cookies.set(guard[0], guard[1])
    const answer = await browser.delete('/user/sessions')

    expect(answer.status).toBe(200)
    expect(answer.set[guard[0]]).toBeUndefined()
    expect(await signedIn(browser)).toBe(true)
    expect(await signedIn(loseTheSession(browser))).toBe(false)
  })

  test('a cookie another browser\'s sign out ended isn\'t given back', async () => {
    const user = await createUser()
    const browser = new Browser()
    await rememberMe(browser, user)
    const other = new Browser(undefined, 'KeyringContract/1.0 (Other)')
    await rememberMe(other, user)
    expect((await other.post('/logout')).status).toBe(204)

    const answer = await browser.delete('/user/sessions')

    expect(answer.status).toBe(200)
    expect(await signedIn(browser)).toBe(true)
    expect(await signedIn(loseTheSession(browser))).toBe(false)
  })

  test('signing out takes the cookie back', async () => {
    const user = await createUser()
    const browser = new Browser()
    await rememberMe(browser, user)

    const answer = await browser.post('/logout')

    expect(answer.status).toBe(204)
    expect(answer.set[REMEMBERED]).toBeNull()
    expect(browser.cookies.has(REMEMBERED)).toBe(false)
  })
})
