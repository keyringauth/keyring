import { describe, expect, test } from 'bun:test'
import { Browser, cookiesOnly } from '../src/browser'
import { baseUrl } from '../src/config'
import { codeFor, signInWithPassword } from '../src/flows'
import { addEmailCode, addRecoveryCodes, addTotp, createUser, latestCodeTo } from '../src/hooks'

// Requiring a second factor (keyring.enrolled): the contract apps' own
// `/enrolled` page sits behind it, and `/enrolled/keys` behind it at
// `aal2,phishing-resistant`, with `/settings/security` as their
// `enrollment_url`. A user who hasn't set up enough is sent there, and once
// they add a sign-in method that meets what the page asked, the
// `authenticator-added` answer hands the page back as `continue`.

const url = (path: string) => baseUrl() + path

/** A page the browser navigated to, as a browser sends `Sec-Fetch-*` for one. */
function navigate(browser: Browser, path: string) {
  return browser.visit('GET', path, undefined, { 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'document' })
}

/** Begin and confirm an authenticator app, and return what confirming answered. */
async function addApp(browser: Browser, password: string): Promise<any> {
  const begun = await browser.post('/user/authenticators/totp', { password })

  expect(begun.status).toBe(200)

  const added = await browser.post('/user/authenticators/totp/confirm', { code: await codeFor(browser, begun.body.enrollment.secret) })

  expect(added.status).toBe(200)
  expect(added.body.status).toBe('authenticator-added')

  return added.body
}

describe('requiring a second factor', () => {
  test('a JSON request without one is told where to set it up', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const answer = await browser.get('/enrolled')

    expect(answer.status).toBe(403)
    expect(answer.body).toEqual({ status: 'enroll-first', message: expect.any(String), redirect: '/settings/security' })
  })

  test('a page visit without one is sent to the enrollment page', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const answer = await browser.visit('GET', '/enrolled')

    expect([302, 303]).toContain(answer.status)
    expect(answer.headers.get('location')).toBe(url('/settings/security'))
  })

  test('recovery codes and an emailed code don\'t count', async () => {
    const user = await createUser()
    await addRecoveryCodes(user)
    await addEmailCode(user)
    const browser = new Browser()

    // The emailed code is a step at sign in.
    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/email-code/send')).status).toBe(200)
    expect((await browser.post('/login/challenge/email-code', { code: await latestCodeTo(user.email) })).status).toBe(200)

    expect((await browser.get('/enrolled')).status).toBe(403)
  })

  test('a user with one, and a guest, go through', async () => {
    expect((await new Browser().get('/enrolled')).status).toBe(200)

    const user = await createUser()
    const { secret } = await addTotp(user)
    const browser = new Browser()

    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })).status).toBe(200)

    expect((await browser.get('/enrolled')).status).toBe(200)

    // A page can ask for more: an authenticator app isn't phishing resistant.
    const keys = await browser.get('/enrolled/keys')

    expect(keys.status).toBe(403)
    expect(keys.body.status).toBe('enroll-first')
  })

  test('the routes for setting one up and signing out are let through', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expect((await browser.get('/user/sessions')).status).toBe(200)
    expect((await browser.post('/user/authenticators/totp', { password: user.password })).status).toBe(200)
    expect((await browser.post('/logout')).status).toBe(204)
  })
})

describe('carrying on afterwards', () => {
  test('the page the browser was going to comes back as continue', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expect((await navigate(browser, '/enrolled?tab=billing')).headers.get('location')).toBe(url('/settings/security'))

    const added = await addApp(browser, user.password)

    expect(added.continue).toBe(url('/enrolled?tab=billing'))
    expect((await browser.get('/enrolled')).status).toBe(200)
  })

  test('an Inertia visit counts as a navigation too', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expect((await browser.inertia('GET', '/enrolled')).headers.get('location')).toBe(url('/settings/security'))

    expect((await addApp(browser, user.password)).continue).toBe(url('/enrolled'))
  })

  test('a fetch() or a prefetch isn\'t remembered', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expect((await browser.get('/enrolled')).status).toBe(403)
    await browser.visit('GET', '/enrolled', undefined, { 'Sec-Fetch-Mode': 'navigate', 'Sec-Purpose': 'prefetch;prerender' })
    await browser.visit('GET', '/enrolled')

    expect((await addApp(browser, user.password)).continue).toBeUndefined()
  })

  test('an emailed code, which isn\'t a second factor, leaves the page saved for one that is', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    await navigate(browser, '/enrolled')

    expect((await browser.post('/user/authenticators/email-code', {})).status).toBe(200)

    const emailed = await browser.post('/user/authenticators/email-code/confirm', { code: await latestCodeTo(user.email) })

    expect(emailed.status).toBe(200)
    expect(emailed.body.continue).toBeUndefined()

    expect((await addApp(browser, user.password)).continue).toBe(url('/enrolled'))
  })

  test('a page that asked for a phishing-resistant key isn\'t handed back for an app', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expect((await navigate(browser, '/enrolled/keys')).headers.get('location')).toBe(url('/settings/security'))

    expect((await addApp(browser, user.password)).continue).toBeUndefined()
  })

  test('a page saved for one account isn\'t handed to the next to sign in', async () => {
    const first = await createUser()
    const second = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, first)

    await navigate(browser, '/enrolled')
    expect((await browser.post('/logout')).status).toBe(204)
    await signInWithPassword(browser, second)

    expect((await addApp(browser, second.password)).continue).toBeUndefined()
  })
})

describe('a browser impersonating someone', () => {
  test.if(cookiesOnly)('goes through, as it can\'t add anything for them', async () => {
    const admin = await createUser({ name: 'Admin Ada' })
    const { secret } = await addTotp(admin)
    const user = await createUser({ name: 'Taylor' })
    const browser = new Browser()

    expect((await browser.post('/login', { email: admin.email, password: admin.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })).status).toBe(200)
    expect((await browser.post(`/impersonate/${user.id}`)).status).toBe(200)

    expect((await browser.get('/enrolled')).status).toBe(200)
  })
})
