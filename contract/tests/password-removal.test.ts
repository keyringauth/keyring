import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, RFC_3339, signedIn } from '../src/flows'
import { addTotp, createUser, mailTo, securityLog, type User } from '../src/hooks'
import { VirtualPasskey } from '../src/passkey'

// A user removing their own password (`DELETE /user/password`): with a
// fresh verification and the password typed again, only while what's left
// can still sign in and meet the policy, and never while the account's
// sign-in methods are frozen. Every other session is signed out, unless the
// user asks to keep them.

const ESTABLISHED = { addedDaysAgo: 8 }

async function passkeyOptions(browser: Browser): Promise<{ challenge: string, rpId: string }> {
  const answer = await browser.get('/login/passkey/options')

  expect(answer.status).toBe(200)

  return answer.body.options
}

async function signInWithPasskey(browser: Browser, passkey: VirtualPasskey) {
  const answer = await browser.post('/login/passkey', { credential: await passkey.assert(await passkeyOptions(browser)) })

  expect(answer.status).toBe(200)
  expect(answer.body.status).toBe('authenticated')
}

/** A user with a password and an established passkey, signed in with the passkey. */
async function withPasskey(): Promise<{ user: User, passkey: VirtualPasskey, browser: Browser }> {
  const user = await createUser()
  const passkey = await VirtualPasskey.for(user, ESTABLISHED)
  const browser = new Browser()
  await signInWithPasskey(browser, passkey)

  return { user, passkey, browser }
}

describe('removing the password', () => {
  test('it\'s removed, every other session is signed out, and the passkey still signs in', async () => {
    const { user, passkey, browser } = await withPasskey()
    const elsewhere = new Browser()
    await signInWithPasskey(elsewhere, passkey)
    const copy = browser.copy()

    const answer = await browser.delete('/user/password', { current_password: user.password })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'password-removed', message: expect.any(String) })

    // This browser carries on, on a new session.
    expect(await signedIn(browser)).toBe(true)
    expect((await copy.get('/user/sessions')).status).toBe(401)
    expect(await signedIn(elsewhere)).toBe(false)

    const withPassword = await new Browser().post('/login', { email: user.email, password: user.password })
    expect(withPassword.status).toBe(422)
    expect(withPassword.body.reason).toBe('invalid_credentials')

    await signInWithPasskey(new Browser(), passkey)

    expect((await securityLog(user)).map(event => event.type)).toContain('password_removed')
    expect((await mailTo(user.email)).map(sent => sent.subject)).toContain('Your password was removed')
  })

  // Whether the others then stay signed in isn't part of the contract, as
  // for a change: Laravel for Rust's guard signs out every session made
  // before the password hash changed.
  test('asking to keep the other sessions is taken', async () => {
    const { user, browser } = await withPasskey()

    expect((await browser.delete('/user/password', { current_password: user.password, sign_out_others: false })).status).toBe(200)

    expect(await signedIn(browser)).toBe(true)
  })

  test('once it\'s gone there\'s nothing to remove, and a new one can be set', async () => {
    const { user, browser } = await withPasskey()

    expect((await browser.delete('/user/password', { current_password: user.password })).status).toBe(200)
    expect((await browser.delete('/user/password', { current_password: user.password })).status).toBe(404)

    // A first password needs no current one.
    const set = await browser.put('/user/password', { password: 'saffron kettle orbit meadow', password_confirmation: 'saffron kettle orbit meadow' })
    expect(set.status).toBe(200)
    expect(set.body.status).toBe('password-updated')
  })

  test('it\'s refused when nothing left could sign in', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user, ESTABLISHED)
    const browser = new Browser()
    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })).status).toBe(200)

    const answer = await browser.delete('/user/password', { current_password: user.password })

    expect(answer.status).toBe(422)
    expect(answer.body).toEqual({ message: expect.any(String), errors: { password: [expect.any(String)] } })
    expect((await securityLog(user)).map(event => event.type)).toContain('password_removal_refused')

    // Still there.
    expect((await new Browser().post('/login', { email: user.email, password: user.password })).status).toBe(202)
  })

  test('it\'s refused for an account whose password is all it has', async () => {
    const user = await createUser()
    const browser = new Browser()
    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(200)

    const answer = await browser.delete('/user/password', { current_password: user.password })

    expect(answer.status).toBe(422)
    expect(answer.body.errors.password).toEqual([expect.any(String)])
  })

  test('a wrong current password is refused as a wrong proof', async () => {
    const { browser } = await withPasskey()

    const answer = await browser.delete('/user/password', { current_password: 'not the password at all' })

    expect(answer.status).toBe(422)
    expect(answer.body).toEqual({ message: expect.any(String), errors: { current_password: [expect.any(String)] }, reason: 'invalid_proof' })
  })

  test('the current password is required', async () => {
    const { browser } = await withPasskey()

    const answer = await browser.delete('/user/password', {})

    expect(answer.status).toBe(422)
    expect(answer.body.errors.current_password).toEqual([expect.any(String)])
  })

  test('a sign_out_others that isn\'t true or false is refused', async () => {
    const { user, browser } = await withPasskey()

    const answer = await browser.delete('/user/password', { current_password: user.password, sign_out_others: 'perhaps' })

    expect(answer.status).toBe(422)
    expect(answer.body.errors.sign_out_others).toEqual([expect.any(String)])
  })

  test('a verification older than 15 minutes has to confirm first', async () => {
    const { user, browser } = await withPasskey()

    browser.travel(16 * 60)

    const answer = await browser.delete('/user/password', { current_password: user.password })

    expect(answer.status).toBe(423)
    expect(answer.body.page).toBe('confirm')
  })

  test('it\'s refused while a new passkey settles in', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()
    await signInWithPasskey(browser, passkey)

    const answer = await browser.delete('/user/password', { current_password: user.password })

    expect(answer.status).toBe(422)
    expect(answer.body.errors.password).toEqual([expect.any(String)])
    expect(answer.body.frozen).toEqual({ reason: 'new-authenticator', until: expect.stringMatching(RFC_3339), skip: [] })
  })

  test('a guest can\'t', async () => {
    expect((await new Browser().delete('/user/password', { current_password: 'anything' })).status).toBe(401)
  })
})
