import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, signedIn } from '../src/flows'
import { addTotp, createUser, partnerToken, securityLog } from '../src/hooks'

// A primary factor of the app's own, `partner`, which signs in whoever a
// partner's one-time token names: at POST /login/partner, Keyring's route
// for any factor that starts a sign in, and from a callback of the app's
// own (Keyring::attempt(), sign_in::attempt()), through the same pipeline,
// policy and security log as the password.

const WRONG = 'These credentials do not match our records.'

// A refusal says why, as a wrong password's does: a field that fails its
// rules is ordinary validation, which says nothing more.
function expectRefused(answer: { status: number, body: any }, message = WRONG) {
  expect(answer.status).toBe(422)
  expect(answer.body).toEqual({
    message: expect.any(String),
    errors: { token: [message] },
    ...(message === WRONG ? { reason: 'invalid_credentials' } : {}),
  })
}

describe('a primary factor of the app\'s own', () => {
  test('its proof signs in at its route', async () => {
    const user = await createUser()
    const browser = new Browser()

    const answer = await browser.post('/login/partner', { token: await partnerToken(user) })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'authenticated', redirect: expect.any(String), alerts: [] })
    expect(await signedIn(browser)).toBe(true)

    const signedInEvents = (await securityLog(user)).filter(event => event.type === 'signed_in')
    expect(signedInEvents).toHaveLength(1)
    expect(signedInEvents[0]?.meta).toEqual({ factors: ['partner'] })
  })

  test('a wrong proof is refused on its field, as a wrong password is', async () => {
    const user = await createUser()
    const browser = new Browser()

    expectRefused(await browser.post('/login/partner', { token: 'not-a-token' }))
    expect(await signedIn(browser)).toBe(false)

    // A token works once.
    const token = await partnerToken(user)
    expect((await browser.post('/login/partner', { token })).status).toBe(200)
    expectRefused(await new Browser().post('/login/partner', { token }))

    // The field the factor names the user by is required.
    expectRefused(await new Browser().post('/login/partner', {}), 'The token field is required.')
  })

  test('a user with a second factor is still asked for it', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const browser = new Browser()

    const answer = await browser.post('/login/partner', { token: await partnerToken(user) })

    expect(answer.status).toBe(202)
    expect(answer.body).toEqual({ status: 'challenge', page: 'challenge', redirect: expect.any(String) })
    expect(await signedIn(browser)).toBe(false)

    const page = await browser.get('/login/challenge')
    expect(page.status).toBe(200)
    expect(page.body.props.factor).toBe('totp')

    const done = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })
    expect(done.status).toBe(200)
    expect(done.body.status).toBe('authenticated')
    expect(await signedIn(browser)).toBe(true)

    const signedInEvents = (await securityLog(user)).filter(event => event.type === 'signed_in')
    expect(signedInEvents[0]?.meta).toEqual({ factors: ['partner', 'totp'] })
  })

  test('a route of the app\'s own signs in with it', async () => {
    const user = await createUser()
    const browser = new Browser()

    expectRefused(await browser.post('/contract/partner/callback', { token: 'not-a-token' }))

    const answer = await browser.post('/contract/partner/callback', { token: await partnerToken(user) })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'authenticated', redirect: expect.any(String), alerts: [] })
    expect(await signedIn(browser)).toBe(true)
  })

  test('only a factor that can start a sign in has the routes', async () => {
    const browser = new Browser()

    for (const factor of ['unknown', 'totp', 'recovery', 'security-key', 'email-code', 'text']) {
      expect((await browser.post(`/login/${factor}`, { code: '12345678' })).status).toBe(404)
    }

    // Options only for a factor that names its own user, like a passkey.
    for (const factor of ['unknown', 'password', 'partner', 'totp']) {
      expect((await browser.get(`/login/${factor}/options`)).status).toBe(404)
    }

    expect(await signedIn(browser)).toBe(false)
  })
})
