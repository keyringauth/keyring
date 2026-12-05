import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { signedIn, signInWithPassword } from '../src/flows'
import { addTotp, createUser } from '../src/hooks'

describe('signing in with a password', () => {
  test('a right password for a user without a second factor signs in at once', async () => {
    const user = await createUser()
    const browser = new Browser()

    const answer = await browser.post('/login', { email: user.email, password: user.password })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'authenticated', redirect: expect.any(String), alerts: [] })
    expect(await signedIn(browser)).toBe(true)
  })

  test('signing in moves the browser to a new session, so cookies from before it are no use', async () => {
    const user = await createUser()
    const browser = new Browser()

    await browser.get('/login')

    // Someone who kept the cookies from before the sign in, as in a session
    // fixation attack.
    const fixed = browser.copy('KeyringContract/1.0 (Copy)')

    await signInWithPassword(browser, user)

    expect(await signedIn(browser)).toBe(true)
    expect(await signedIn(fixed)).toBe(false)
  })

  test('the address is matched without regard to case', async () => {
    const user = await createUser()
    const browser = new Browser()

    const answer = await browser.post('/login', { email: user.email.toUpperCase(), password: user.password })

    expect(answer.status).toBe(200)
    expect(answer.body.status).toBe('authenticated')
  })

  test('a wrong password is a 422 on the username field, and signs nobody in', async () => {
    const user = await createUser()
    const browser = new Browser()

    const answer = await browser.post('/login', { email: user.email, password: 'not the password' })

    expect(answer.status).toBe(422)
    expect(answer.body).toEqual({ message: expect.any(String), errors: { email: [expect.any(String)] }, reason: 'invalid_credentials' })
    expect(await signedIn(browser)).toBe(false)
  })

  test('an address nobody has gets the same answer as a wrong password', async () => {
    const user = await createUser()

    const wrong = await new Browser().post('/login', { email: user.email, password: 'not the password' })
    const nobody = await new Browser().post('/login', { email: `nobody-${crypto.randomUUID()}@example.test`, password: 'not the password' })

    expect(nobody.status).toBe(422)
    expect(nobody.body).toEqual(wrong.body)
  })

  test('missing fields are a 422 naming each one', async () => {
    const answer = await new Browser().post('/login', {})

    expect(answer.status).toBe(422)
    expect(answer.body).toEqual({
      message: expect.any(String),
      errors: { email: [expect.any(String)], password: [expect.any(String)] },
    })
  })

  test('too many wrong passwords for one account are a 429 on the username field, even with the right one', async () => {
    const user = await createUser()
    const browser = new Browser()

    // Five a minute for an account, by default.
    for (let attempt = 0; attempt < 5; attempt++) {
      expect((await browser.post('/login', { email: user.email, password: 'not the password' })).status).toBe(422)
    }

    const answer = await browser.post('/login', { email: user.email, password: user.password })

    expect(answer.status).toBe(429)
    expect(answer.body).toEqual({ message: expect.any(String), errors: { email: [expect.any(String)] }, reason: 'throttled' })
    expect(await signedIn(browser)).toBe(false)
  })

  test('a password alone doesn\'t sign in a user with an authenticator app', async () => {
    const user = await createUser()
    await addTotp(user)
    const browser = new Browser()

    const answer = await browser.post('/login', { email: user.email, password: user.password })

    // A second factor is still to come: whatever the answer says about it,
    // it isn't a sign in.
    expect(answer.status).not.toBe(200)
    expect(answer.body?.status).not.toBe('authenticated')
    expect(await signedIn(browser)).toBe(false)
  })
})
