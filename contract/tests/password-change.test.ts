import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { baseUrl } from '../src/config'
import { confirm, signedIn, signInWithPassword } from '../src/flows'
import { createUser, mailTo, requirePasswordChange, securityLog, type User } from '../src/hooks'

// Changing the password while signed in: it needs a fresh verification and
// the current password, and signs every other session out unless the user
// asks it not to. A user held until they choose a new one can do nothing
// else meanwhile.

const NEW_PASSWORD = 'saffron kettle orbit meadow'

function change(user: User, password = NEW_PASSWORD, extra: Record<string, unknown> = {}) {
  return { current_password: user.password, password, password_confirmation: password, ...extra }
}

async function signedInTwice(): Promise<{ user: User, here: Browser, elsewhere: Browser }> {
  const user = await createUser()
  const here = new Browser()
  const elsewhere = new Browser()
  await signInWithPassword(here, user)
  await signInWithPassword(elsewhere, user)

  return { user, here, elsewhere }
}

describe('changing the password', () => {
  test('the new password is saved, and every other session is signed out', async () => {
    const { user, here, elsewhere } = await signedInTwice()
    const copy = here.copy()

    const answer = await here.put('/user/password', change(user))

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'password-updated', message: expect.any(String) })

    // This browser carries on, on a new session: a copy of its cookies is out.
    expect(await signedIn(here)).toBe(true)
    expect((await copy.get('/user/sessions')).status).toBe(401)

    const after = await elsewhere.get('/user/sessions')
    expect(after.status).toBe(401)
    expect(after.body.status).toBe('signed-out')

    expect((await new Browser().post('/login', { email: user.email, password: user.password })).status).toBe(422)
    expect((await new Browser().post('/login', { email: user.email, password: NEW_PASSWORD })).status).toBe(200)

    expect((await securityLog(user)).find(event => event.type === 'password_changed')).toMatchObject({ severity: 'notice', meta: null })
    expect((await mailTo(user.email)).map(sent => sent.subject)).toContain('Your password was changed')
  })

  // Whether the others then stay signed in isn't part of the contract: the
  // PHP package keeps them, and Laravel for Rust's guard signs out every session
  // made before a password changed (see the crate's README).
  test('asking to leave the other sessions signed in is taken', async () => {
    const { user, here } = await signedInTwice()

    const answer = await here.put('/user/password', change(user, NEW_PASSWORD, { sign_out_others: false }))

    expect(answer.status).toBe(200)
    expect(await signedIn(here)).toBe(true)
  })

  test('a sign_out_others that isn\'t true or false is refused', async () => {
    const { user, here } = await signedInTwice()

    const answer = await here.put('/user/password', change(user, NEW_PASSWORD, { sign_out_others: 'perhaps' }))

    expect(answer.status).toBe(422)
    expect(answer.body.errors.sign_out_others).toEqual([expect.any(String)])
  })

  test('a wrong current password is refused as a wrong proof', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const answer = await browser.put('/user/password', change({ ...user, password: 'not the password at all' }))

    // As a wrong password to add a sign-in method is.
    expect(answer.status).toBe(422)
    expect(answer.body).toEqual({ message: expect.any(String), errors: { current_password: [expect.any(String)] }, reason: 'invalid_proof' })
  })

  test('the current password is asked for', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const answer = await browser.put('/user/password', { password: NEW_PASSWORD, password_confirmation: NEW_PASSWORD })

    expect(answer.status).toBe(422)
    expect(answer.body.errors.current_password).toEqual([expect.any(String)])
    expect(answer.body.reason).toBeUndefined()
  })

  test('the current password again is refused as unchanged', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const answer = await browser.put('/user/password', change(user, user.password))

    expect(answer.status).toBe(422)
    expect(answer.body.errors.password).toEqual([expect.any(String)])
    // Nothing changed, so nobody was signed out.
    expect(await signedIn(browser)).toBe(true)
  })

  test('the new password is the app\'s action\'s to check', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const answer = await browser.put('/user/password', change(user, 'short'))

    expect(answer.status).toBe(422)
    expect(answer.body.errors.password).toEqual(expect.any(Array))
  })

  test('it needs a verification from the last 15 minutes', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)
    browser.travel(16 * 60)

    const stale = await browser.put('/user/password', change(user))
    expect(stale.status).toBe(423)
    expect(stale.body).toMatchObject({ page: 'confirm' })

    expect((await confirm(browser, { password: user.password })).status).toBe(200)
    expect((await browser.put('/user/password', change(user))).status).toBe(200)
  })

  test('a guest is turned away', async () => {
    const answer = await new Browser().put('/user/password', { password: NEW_PASSWORD })

    expect(answer.status).toBe(401)
  })
})

describe('a password hold', () => {
  test('keeps the user to changing their password, and the change lets them go', async () => {
    const user = await createUser()
    expect(await requirePasswordChange(user, 'Found in a breach')).toBe(true)
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const held = await browser.get('/user/sessions')
    expect(held.status).toBe(403)
    // The contract apps' password_change_url, as it's set.
    expect(held.body).toEqual({ status: 'change-password', message: expect.any(String), redirect: '/settings/password' })

    const changed = await browser.put('/user/password', change(user))
    expect(changed.status).toBe(200)
    expect(changed.body.status).toBe('password-updated')

    expect((await browser.get('/user/sessions')).status).toBe(200)
  })

  test('the password it was placed over can\'t be chosen again', async () => {
    const user = await createUser()
    await requirePasswordChange(user)
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expect((await browser.put('/user/password', change(user))).status).toBe(200)

    const back = await browser.put('/user/password', {
      current_password: NEW_PASSWORD,
      password: user.password,
      password_confirmation: user.password,
    })

    expect(back.status).toBe(422)
    expect(back.body.errors.password).toEqual([expect.any(String)])
  // Two changes, each a few password hashes: more than bun's own five
  // seconds where the server hashes as slowly as production does.
  }, 30_000)

  test('signing out still works', async () => {
    const user = await createUser()
    await requirePasswordChange(user)
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expect((await browser.post('/logout')).status).toBe(204)
  })
})

describe('carrying on after a password hold', () => {
  const url = (path: string) => baseUrl() + path

  /** A page the browser navigated to, as a browser sends `Sec-Fetch-*` for one. */
  function navigate(browser: Browser, path: string) {
    return browser.visit('GET', path, undefined, { 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'document' })
  }

  async function held(): Promise<{ user: User, browser: Browser }> {
    const user = await createUser()
    await requirePasswordChange(user)
    const browser = new Browser()
    await signInWithPassword(browser, user)

    return { user, browser }
  }

  test('the change answers the page the hold stopped the browser on as its redirect', async () => {
    const { user, browser } = await held()

    expect((await navigate(browser, '/enrolled?tab=billing')).headers.get('location')).toBe(url('/settings/password'))

    const changed = await browser.put('/user/password', change(user))

    expect(changed.status).toBe(200)
    expect(changed.body).toEqual({ status: 'password-updated', message: expect.any(String), redirect: url('/enrolled?tab=billing') })
  }, 30_000)

  test('a page visit is sent on to it', async () => {
    const { user, browser } = await held()

    await navigate(browser, '/enrolled')

    const changed = await browser.visit('PUT', '/user/password', change(user) as Record<string, string>)

    expect([302, 303]).toContain(changed.status)
    expect(changed.headers.get('location')).toBe(url('/enrolled'))
  }, 30_000)

  test('it\'s kept through a wrong current password, for the try that works', async () => {
    const { user, browser } = await held()

    await navigate(browser, '/enrolled')

    expect((await browser.put('/user/password', { ...change(user), current_password: 'not the password' })).status).toBe(422)

    expect((await browser.put('/user/password', change(user))).body.redirect).toBe(url('/enrolled'))
  }, 30_000)

  test('nothing saved, a fetch() or Keyring\'s own page goes nowhere new', async () => {
    const { user, browser } = await held()

    // Neither a fetch() nor a page of Keyring's own is a place to come back to.
    await browser.get('/enrolled')
    await navigate(browser, '/user/sessions')

    const changed = await browser.put('/user/password', change(user))

    expect(changed.status).toBe(200)
    expect(changed.body.redirect).toBeUndefined()
  }, 30_000)
})
