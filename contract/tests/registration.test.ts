import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { signedIn } from '../src/flows'
import { createUser, linkIn, mailTo, securityLog } from '../src/hooks'

// Registering, where the form never shows whether an address has an
// account (registration.reveal_taken off, as by default): every address
// gets the same answer, nobody is signed in, and a new user signs in once
// they've followed the link emailed to them.

const PASSWORD = 'violet hammock gravel tundra'

function newAddress(): string {
  return `register-${crypto.randomUUID()}@example.test`
}

function form(email: string, password = PASSWORD) {
  return { name: 'Ada Example', email, password, password_confirmation: password }
}

/** What every registration answers, whoever had the address. */
function expectReceived(answer: { status: number, body: any }) {
  expect(answer.status).toBe(200)
  expect(answer.body).toEqual({
    status: 'registration-received',
    message: expect.any(String),
    page: 'login',
    redirect: expect.any(String),
  })
}

describe('registering', () => {
  test('the page has nothing to show', async () => {
    const answer = await new Browser().get('/register')

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ page: 'register', props: {} })
  })

  test('the login page offers registration and password resets', async () => {
    const answer = await new Browser().get('/login')

    expect(answer.body.props).toMatchObject({ canRegister: true, canResetPassword: true })
  })

  test('a form without its fields is refused on each', async () => {
    const answer = await new Browser().post('/register', {})

    expect(answer.status).toBe(422)
    expect(Object.keys(answer.body.errors)).toEqual(expect.arrayContaining(['name', 'email', 'password']))
  })

  test('a password bcrypt would cut short is refused', async () => {
    // Not a letter hex has: a password made up of the address, a UUID,
    // would be refused for that too.
    const answer = await new Browser().post('/register', form(newAddress(), 'x'.repeat(80)))

    expect(answer.status).toBe(422)
    expect(answer.body.errors.password).toEqual([expect.any(String)])
  })

  test('a new address is received, mailed a link, and can\'t sign in until it\'s followed', async () => {
    const browser = new Browser()
    const email = newAddress()

    expectReceived(await browser.post('/register', form(email)))
    expect(await signedIn(browser)).toBe(false)

    const [mail] = await mailTo(email)
    expect(mail).toBeDefined()
    expect(linkIn(mail!, '/email/verify/')).toMatch(/^\/email\/verify\/[^/]+\/[0-9a-f]{40}\?expires=\d+&signature=[0-9a-f]{64}$/)

    // A right password tells nobody the address was free.
    const signIn = await new Browser().post('/login', { email, password: PASSWORD })
    expect(signIn.status).toBe(422)
    expect(signIn.body.errors.email).toEqual([expect.any(String)])
  })

  test('a taken address gets the same answer, and is mailed that someone tried', async () => {
    const user = await createUser()

    expectReceived(await new Browser().post('/register', form(user.email)))

    const [mail] = await mailTo(user.email)
    expect(mail).toBeDefined()
    expect(linkIn(mail!, '/email/verify/')).toBeNull()
    expect(linkIn(mail!, '/login')).toBe('/login')

    // The account it has is as it was.
    expect((await new Browser().post('/login', { email: user.email, password: user.password })).status).toBe(200)
  })

  test('an address registered twice before it\'s verified is mailed another link', async () => {
    const email = newAddress()

    expectReceived(await new Browser().post('/register', form(email)))
    expectReceived(await new Browser().post('/register', form(email, 'another long passphrase here')))

    const mail = await mailTo(email, 2)
    expect(mail).toHaveLength(2)
    expect(linkIn(mail[1]!, '/email/verify/')).not.toBeNull()
  })

  test('following the link signed out, then signing in from that browser, verifies the address', async () => {
    const email = newAddress()
    await new Browser().post('/register', form(email))
    const link = linkIn((await mailTo(email))[0]!, '/email/verify/')!

    const browser = new Browser()
    const opened = await browser.get(link)

    expect(opened.status).toBe(401)
    expect(opened.body).toEqual({ status: 'sign-in-to-verify', message: expect.any(String), page: 'login', redirect: expect.any(String) })

    const signIn = await browser.post('/login', { email, password: PASSWORD })
    expect(signIn.status).toBe(200)
    expect(signIn.body.status).toBe('authenticated')

    // Verified: any browser can sign in now, and the link says so.
    expect((await new Browser().post('/login', { email, password: PASSWORD })).status).toBe(200)

    const again = await browser.get(link)
    expect(again.status).toBe(200)
    expect(again.body).toEqual({ status: 'email-verified', message: expect.any(String), justNow: false, redirect: expect.any(String) })

    expect((await securityLog({ email, password: PASSWORD })).map(event => event.type)).toContain('signed_in')
  })

  test('another browser\'s followed link doesn\'t let this one sign in', async () => {
    const email = newAddress()
    await new Browser().post('/register', form(email))
    const link = linkIn((await mailTo(email))[0]!, '/email/verify/')!

    await new Browser().get(link)

    expect((await new Browser().post('/login', { email, password: PASSWORD })).status).toBe(422)
  })
})
