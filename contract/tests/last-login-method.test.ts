import { describe, expect, test } from 'bun:test'
import { type Answer, Browser } from '../src/browser'
import { codeFor, confirm, signInWithPassword } from '../src/flows'
import { addTotp, createUser, type User } from '../src/hooks'
import { type Account, PROVIDER, signIn } from '../src/idp'

// The last login method: a sign in that completes leaves a cookie naming
// what started it, the factor's key or "sso:" and the provider, which the
// page's scripts can read and the login page gives back as its
// lastLoginMethod prop, as long as the page still offers that method. The
// app serves plain HTTP, so the cookie keeps its plain name. Each app says
// no for a user whose name starts with "Private", as a consent record would.

const COOKIE = 'last_login_method'

/** The method the response remembered, decoded as a page's scripts decode it, or null. */
function remembered(answer: Answer): string | null {
  const set = answer.set[COOKIE]

  return set ? decodeURIComponent(set.value) : null
}

/** The login page's lastLoginMethod for a browser holding this cookie. */
async function propFor(value: string): Promise<unknown> {
  const browser = new Browser()
  browser.cookies.set(COOKIE, { name: COOKIE, value: encodeURIComponent(value), httpOnly: false, secure: false, sameSite: 'lax', path: '/', domain: null })

  const page = await browser.get('/login')

  expect(page.status).toBe(200)

  return page.body.props.lastLoginMethod
}

describe('remembering the method', () => {
  test('a password sign in sets a cookie the page\'s scripts can read, for 30 days', async () => {
    const user = await createUser()

    const answer = await signInWithPassword(new Browser(), user)

    expect(answer.set[COOKIE]).toMatchObject({ value: 'password', httpOnly: false, sameSite: 'lax' })
    const header = answer.headers.getSetCookie().find(cookie => cookie.startsWith(`${COOKIE}=`))
    // The server may round the lifetime down a second as it crosses one, so allow either.
    const maxAge = Number(header?.toLowerCase().match(/max-age=(\d+)/)?.[1])
    expect(maxAge).toBeGreaterThanOrEqual(30 * 24 * 60 * 60 - 1)
    expect(maxAge).toBeLessThanOrEqual(30 * 24 * 60 * 60)
  })

  test('nothing is set until the second factor is proved, then it names the first', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const browser = new Browser()

    const first = await browser.post('/login', { email: user.email, password: user.password })
    const second = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })

    expect(first.status).toBe(202)
    expect(first.set).not.toHaveProperty(COOKIE)
    expect(second.status).toBe(200)
    expect(remembered(second)).toBe('password')
  })

  test('a wrong password sets nothing', async () => {
    const user = await createUser()

    const answer = await new Browser().post('/login', { email: user.email, password: 'not the password' })

    expect(answer.status).toBe(422)
    expect(answer.set).not.toHaveProperty(COOKIE)
  })

  test('the app saying no sets nothing, and takes back the cookie the browser had', async () => {
    const user = await createUser({ name: 'Private Pat' })
    const browser = new Browser()
    browser.cookies.set(COOKIE, { name: COOKIE, value: 'passkey', httpOnly: false, secure: false, sameSite: 'lax', path: '/', domain: null })

    const answer = await signInWithPassword(browser, user)

    expect(answer.set[COOKIE]).toBeNull()
    expect(browser.cookies.has(COOKIE)).toBe(false)
  })

  test('a step-up sets nothing', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const answer = await confirm(browser, { password: user.password })

    expect(answer.status).toBe(200)
    expect(answer.set).not.toHaveProperty(COOKIE)
  })

  test('impersonating someone sets nothing', async () => {
    const admin = await createUser({ name: 'Admin Ada' })
    const { secret } = await addTotp(admin)
    const user = await createUser({ name: 'Taylor' })
    const browser = new Browser()
    expect((await browser.post('/login', { email: admin.email, password: admin.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })).status).toBe(200)

    const answer = await browser.post(`/impersonate/${user.id}`)

    expect(answer.status).toBe(200)
    expect(answer.body.status).toBe('impersonation-started')
    expect(answer.set).not.toHaveProperty(COOKIE)
  })

  test('a single sign-on is remembered by its provider', async () => {
    const user = await createUser()
    const at: Account = { subject: `contract-last-${Date.now()}`, email: `last-${Date.now()}@idp.test` }
    const linking = new Browser()
    await signInWithPassword(linking, user)
    const begun = await linking.post('/user/authenticators/sso', { provider: PROVIDER, password: user.password })
    expect(begun.status).toBe(200)
    const linked = await linking.get(signIn(begun.body.enrollment.url, { ...at, clock: linking.clock }))
    expect(linked.body.status).toBe('authenticator-added')
    expect(linked.set).not.toHaveProperty(COOKIE)

    const browser = new Browser()
    const redirect = await browser.get(`/auth/${PROVIDER}/redirect`)
    const answer = await browser.get(signIn(redirect.body.url, { ...at, clock: browser.clock }))

    expect(answer.status).toBe(200)
    expect(remembered(answer)).toBe(`sso:${PROVIDER}`)
  })
})

describe('reading it back', () => {
  test('the login page gives back a method it offers', async () => {
    expect(await propFor('password')).toBe('password')
    expect(await propFor('passkey')).toBe('passkey')
    expect(await propFor(`sso:${PROVIDER}`)).toBe(`sso:${PROVIDER}`)
  })

  test('the login page gives null for one it doesn\'t offer, or none', async () => {
    for (const value of ['nope', 'totp', 'sso', 'sso:', 'sso:gone', '<script>alert(1)</script>']) {
      expect(await propFor(value)).toBeNull()
    }

    expect((await new Browser().get('/login')).body.props.lastLoginMethod).toBeNull()
  })

  test('the cookie a sign in set is what the login page gives back', async () => {
    const user: User = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)
    await browser.post('/logout')

    expect((await browser.get('/login')).body.props.lastLoginMethod).toBe('password')
  })
})
