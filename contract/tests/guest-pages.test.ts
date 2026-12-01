import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { baseUrl } from '../src/config'
import { codeFor, signedIn, signInWithPassword } from '../src/flows'
import { addTotp, createUser, type User } from '../src/hooks'

// Pages that also serve guests (sessions.continue_as_guest): the contract
// app's `GET /welcome`, which answers who is signed in and the status
// flashed to it. A page visit there whose session ended is asked for
// again, as a guest, rather than sent to log in.

function url(path: string): string {
  return baseUrl() + path
}

/**
 * Sign the user's other browsers out from a new one, so the next request
 * of each finds its session ended.
 */
async function signOutOthers(user: User): Promise<void> {
  const other = new Browser(undefined, 'KeyringContract/1.0 (Elsewhere)')
  await signInWithPassword(other, user)

  expect((await other.delete('/user/sessions')).status).toBe(200)
}

async function endedSession(): Promise<Browser> {
  const user = await createUser()
  const browser = new Browser()
  await signInWithPassword(browser, user)

  const before = await browser.visit('GET', '/welcome')

  expect(before.status).toBe(200)
  expect(before.body).toEqual({ user: user.id, status: null })

  await signOutOthers(user)

  return browser
}

describe('a page that also serves guests', () => {
  test('a page visit whose session ended is sent back to the same URL, signed out, with the status flashed', async () => {
    const browser = await endedSession()

    const ended = await browser.visit('GET', '/welcome?from=email')

    expect(ended.status).toBe(302)
    expect(ended.headers.get('location')).toBe(url('/welcome?from=email'))
    expect(ended.headers.get('clear-site-data')).toBe('"cache", "storage"')

    const again = await browser.visit('GET', '/welcome?from=email')

    expect(again.status).toBe(200)
    expect(again.body).toEqual({ user: null, status: 'signed-out' })

    // The status was for that one page.
    expect((await browser.visit('GET', '/welcome')).body).toEqual({ user: null, status: null })
  })

  test('no intended URL is saved: the next sign in goes home', async () => {
    const user = await createUser()
    const home = (await signInWithPassword(new Browser(), user)).body.redirect
    const browser = new Browser()
    await signInWithPassword(browser, user)
    await signOutOthers(user)

    expect((await browser.visit('GET', '/welcome')).status).toBe(302)

    const signedInAgain = await browser.post('/login', { email: user.email, password: user.password })

    expect(signedInAgain.body.redirect).toBe(home)
  })

  test('an Inertia visit is told to load the page in full', async () => {
    const browser = await endedSession()

    const ended = await browser.inertia('GET', '/welcome')

    expect(ended.status).toBe(409)
    expect(ended.headers.get('x-inertia-location')).toBe(url('/welcome'))
    expect(ended.headers.get('clear-site-data')).toBe('"cache", "storage"')
    expect((await browser.visit('GET', '/welcome')).body).toEqual({ user: null, status: 'signed-out' })
  })

  test('a JSON request still gets the signed-out 401', async () => {
    const browser = await endedSession()

    const ended = await browser.get('/welcome')

    expect(ended.status).toBe(401)
    expect(ended.body).toEqual({ status: 'signed-out', message: expect.any(String), page: 'login', redirect: expect.any(String) })
  })

  test('a page listed by a pattern carries on as a guest too', async () => {
    const browser = await endedSession()

    const ended = await browser.visit('GET', '/docs/install')

    expect(ended.status).toBe(302)
    expect(ended.headers.get('location')).toBe(url('/docs/install'))
    expect((await browser.visit('GET', '/docs/install')).body).toEqual({ user: null, status: 'signed-out' })
  })

  test('a session signed out by a new password chosen elsewhere carries on as a guest', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const elsewhere = new Browser(undefined, 'KeyringContract/1.0 (Elsewhere)')
    await signInWithPassword(elsewhere, user)
    const password = 'saffron kettle orbit meadow'
    expect((await elsewhere.put('/user/password', { current_password: user.password, password, password_confirmation: password })).status).toBe(200)

    const ended = await browser.visit('GET', '/welcome')

    expect(ended.status).toBe(302)
    expect(ended.headers.get('location')).toBe(url('/welcome'))
    expect((await browser.visit('GET', '/welcome')).body).toEqual({ user: null, status: 'signed-out' })
  })

  test('a page not listed is sent to log in', async () => {
    const browser = await endedSession()

    const ended = await browser.visit('GET', '/user/sessions')

    expect(ended.status).toBe(302)
    expect(ended.headers.get('location')).toBe(url('/login'))
  })

  test('an impersonation that signs out with nothing to go back to carries on as a guest too', async () => {
    const admin = await createUser({ name: 'Admin Ada' })
    const { secret } = await addTotp(admin)
    const browser = new Browser()

    expect((await browser.post('/login', { email: admin.email, password: admin.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })).status).toBe(200)

    const user = await createUser({ name: 'Taylor' })

    expect((await browser.post(`/impersonate/${user.id}`)).status).toBe(200)
    expect((await browser.visit('GET', '/welcome')).body).toEqual({ user: user.id, status: null })

    // The admin's own session ends, from another browser of theirs, half a
    // minute on so the code is a new one.
    const elsewhere = new Browser(undefined, 'KeyringContract/1.0 (Elsewhere)').travel(30)
    expect((await elsewhere.post('/login', { email: admin.email, password: admin.password })).status).toBe(202)
    expect((await elsewhere.post('/login/challenge/totp', { code: await codeFor(elsewhere, secret) })).status).toBe(200)
    expect((await elsewhere.delete('/user/sessions')).status).toBe(200)

    const ended = await browser.visit('GET', '/welcome')

    expect(ended.status).toBe(302)
    expect(ended.headers.get('location')).toBe(url('/welcome'))
    expect((await browser.visit('GET', '/welcome')).body).toEqual({ user: null, status: 'signed-out' })
    expect(await signedIn(browser)).toBe(false)
  })
})
