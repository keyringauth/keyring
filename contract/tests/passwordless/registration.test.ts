import { describe, expect, test } from 'bun:test'
import { Browser } from '../../src/browser'
import { passwordless, signInByEmail, signedIn, signUpWithProvider } from '../../src/flows'
import { createUser, linkIn, mailTo } from '../../src/hooks'
import { VirtualPasskey } from '../../src/passkey'

// Registering without a password: the form takes a name and an address,
// answers the same whoever had the address, and the new account, which has
// no password, signs in with a code emailed to it. That first sign-in proves
// the address, so it verifies it, and is fresh enough to add a passkey
// straight away. Signing up with a provider, through the app's own routes,
// makes an account without a password too, signed in straight away.

function newAddress(): string {
  return `register-${crypto.randomUUID()}@example.test`
}

function expectReceived(answer: { status: number, body: any }) {
  expect(answer.status).toBe(200)
  expect(answer.body).toEqual({
    status: 'registration-received',
    message: expect.any(String),
    page: 'login',
    redirect: expect.any(String),
  })
}

describe.skipIf(!passwordless)('registering without a password', () => {
  test('a form without its fields is refused on each, and asks for no password', async () => {
    const answer = await new Browser().post('/register', {})

    expect(answer.status).toBe(422)
    expect(Object.keys(answer.body.errors).sort()).toEqual(['email', 'name'])
  })

  test('a new address is received, and signs in with an emailed code, which verifies it', async () => {
    const email = newAddress()
    const browser = new Browser()

    expectReceived(await browser.post('/register', { name: 'Ada Example', email }))
    expect(await signedIn(browser)).toBe(false)

    // The verification link, as for any registration.
    const [link] = await mailTo(email)
    expect(linkIn(link!, '/email/verify/')).not.toBeNull()

    const answer = await signInByEmail(browser, email)

    expect(answer.status).toBe(200)
    expect(answer.body.status).toBe('authenticated')

    // Verified: the notice page sends a verified user on.
    const notice = await browser.get('/email/verify')
    expect(notice.status).toBe(200)
    expect(notice.body).toMatchObject({ status: 'email-verified', justNow: false })
  })

  test('the new account adds a passkey straight away, and signs in with it', async () => {
    const email = newAddress()
    const browser = new Browser()
    await browser.post('/register', { name: 'Ada Example', email })
    expect((await signInByEmail(browser, email)).status).toBe(200)

    const options = (await browser.post('/user/authenticators/passkey', {})).body.enrollment.options
    const passkey = await VirtualPasskey.create()
    const added = await browser.post('/user/authenticators/passkey/confirm', { credential: await passkey.attest(options) })

    expect(added.status).toBe(200)
    expect(added.body.status).toBe('authenticator-added')

    const other = new Browser()
    const login = (await other.get('/login/passkey/options')).body.options
    const signIn = await other.post('/login/passkey', { credential: await passkey.assert(login) })

    expect(signIn.status).toBe(200)
    expect(signIn.body.status).toBe('authenticated')
  })

  test('a taken address gets the same answer, and is mailed that someone tried', async () => {
    const user = await createUser()

    expectReceived(await new Browser().post('/register', { name: 'Ada Example', email: user.email }))

    const [mail] = await mailTo(user.email)
    expect(mail).toBeDefined()
    expect(linkIn(mail!, '/email/verify/')).toBeNull()
    expect(linkIn(mail!, '/login')).toBe('/login')
    expect(linkIn(mail!, '/forgot-password')).toBeNull()
  })

  test('signing up with a provider makes an account and signs it in, and it signs in through the pipeline after', async () => {
    const subject = `register-${crypto.randomUUID()}`
    const at = { subject, email: `${subject}@idp.test` }
    const browser = new Browser()

    const answer = await signUpWithProvider(browser, at)

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'signed-up', user: expect.any(Number) })
    expect(await signedIn(browser)).toBe(true)

    const again = await signUpWithProvider(new Browser(), at)

    expect(again.status).toBe(200)
    expect(again.body).toEqual({ status: 'authenticated', redirect: expect.any(String), alerts: [] })
  })
})
