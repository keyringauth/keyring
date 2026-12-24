import { describe, expect, test } from 'bun:test'
import { Browser } from '../../src/browser'
import { baseUrl } from '../../src/config'
import { codeFor, emailSignIn, signInByEmail, signedIn, signInWithPassword, signUpWithProvider } from '../../src/flows'
import { addEmailCode, addTotp, CODE_SUBJECT, codeIn, createUser, linkIn, mailTo } from '../../src/hooks'

// Emailed codes that sign in (`EmailCode::asSignIn()->withLink()`) in an
// app that also has passwords: either one starts a sign in, the password
// keeps working beside the code, and the code is never a factor, so a
// session it starts is AAL1 however the account is set up.

const LINK = '/login/challenge/email-code/link'

describe.skipIf(!emailSignIn)('email sign-in beside a password', () => {
  test('the login page offers both', async () => {
    const answer = await new Browser().get('/login')

    expect(answer.status).toBe(200)
    expect(answer.body.props).toMatchObject({
      canResetPassword: true,
      canSignInWithPassword: true,
      emailSignIn: { length: 8, sent: false, expiresAt: null },
    })
  })

  test('a user with a password signs in with an emailed code', async () => {
    const user = await createUser()
    const browser = new Browser()

    const answer = await signInByEmail(browser, user.email)

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'authenticated', redirect: baseUrl() + '/dashboard', alerts: [] })
    expect(await signedIn(browser)).toBe(true)
  })

  test('a user with a password signs in with the email\'s link', async () => {
    const user = await createUser()
    const browser = new Browser()
    expect((await browser.post('/login/email-code/send', { email: user.email })).status).toBe(200)
    const mail = (await mailTo(user.email)).find(message => message.subject === CODE_SUBJECT)!
    const link = linkIn(mail, LINK)!

    const page = await browser.get(link)
    expect(page.body.props).toMatchObject({ code: codeIn(mail), sameBrowser: true, url: LINK })

    const pressed = await browser.post(LINK, { code: codeIn(mail) })

    expect(pressed.status).toBe(200)
    expect(pressed.body).toEqual({ status: 'authenticated', redirect: baseUrl() + '/dashboard', alerts: [] })
    expect(await signedIn(browser)).toBe(true)
  })

  test('the password still signs in, with no emailed step after it, even for a user with a row stored for one', async () => {
    // An email-code authenticator, as an extra step stores one: left aside
    // while codes sign in.
    const user = await createUser()
    await addEmailCode(user, { addedDaysAgo: 8 })

    await signInWithPassword(new Browser(), user)

    // A new device's notice, but no code.
    expect((await mailTo(user.email)).map(mail => mail.subject)).not.toContain(CODE_SUBJECT)

    // And after an email sign-in, too.
    expect((await signInByEmail(new Browser(), user.email)).status).toBe(200)
    await signInWithPassword(new Browser(), user)
  })

  test('a wrong password is still refused', async () => {
    const user = await createUser()

    const answer = await new Browser().post('/login', { email: user.email, password: 'not the password' })

    expect(answer.status).toBe(422)
    expect(answer.body).toEqual({ message: expect.any(String), errors: { email: [expect.any(String)] }, reason: 'invalid_credentials' })
  })

  test('an email sign-in alone is AAL1, as the password alone is', async () => {
    const user = await createUser()

    // With no second factor, the AAL2 route sends either one to enroll.
    const byEmail = new Browser()
    expect((await signInByEmail(byEmail, user.email)).status).toBe(200)
    const fromEmail = await byEmail.get('/contract/aal2')
    expect(fromEmail.status).toBe(403)
    expect(fromEmail.body.status).toBe('enroll-first')

    const byPassword = new Browser()
    await signInWithPassword(byPassword, user)
    const fromPassword = await byPassword.get('/contract/aal2')
    expect(fromPassword.status).toBe(403)
    expect(fromPassword.body.status).toBe('enroll-first')
  })

  test('with an authenticator app, the code is no factor: the policy asks for the app and then the password after it', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user, { addedDaysAgo: 8 })
    const browser = new Browser()

    const first = await signInByEmail(browser, user.email)
    expect(first.status).toBe(202)
    expect(first.body).toMatchObject({ status: 'challenge', page: 'challenge' })
    expect((await browser.get('/login/challenge')).body.props.factor).toBe('totp')

    // The app is one factor, and the code none, so two take the password too.
    const second = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })
    expect(second.status).toBe(202)
    expect(second.body).toMatchObject({ status: 'challenge', page: 'challenge' })
    expect((await browser.get('/login/challenge')).body.props.factor).toBe('password')
    expect(await signedIn(browser)).toBe(false)

    const done = await browser.post('/login/challenge/password', { password: user.password })
    expect(done.status).toBe(200)
    expect(done.body.status).toBe('authenticated')
    expect((await browser.get('/contract/aal2')).status).toBe(200)
  })

  test('with an authenticator app, a policy that asks for one factor takes the code alone, and the session is AAL1', async () => {
    // "Wary" users need one factor unless the new_device signal fires.
    const user = await createUser({ name: 'Wary Wren' })
    await addTotp(user, { addedDaysAgo: 8 })
    const browser = new Browser()

    const answer = await signInByEmail(browser, user.email)

    expect(answer.status).toBe(200)
    expect(answer.body.status).toBe('authenticated')

    // Enrolled, so the AAL2 route asks for a step-up rather than enrollment.
    const aal2 = await browser.get('/contract/aal2')
    expect(aal2.status).toBe(423)
    expect(aal2.body).toMatchObject({ page: 'confirm' })
  })

  test('the code is never offered as a step after the password, even to a user with a row stored for one', async () => {
    // With an authenticator app enrolled, an app wired with the extra step
    // asks for the app here too; the test without one, above, is what tells
    // the two apart. This one pins the challenge after the password.
    const user = await createUser()
    await addEmailCode(user, { addedDaysAgo: 8 })
    const { secret } = await addTotp(user, { addedDaysAgo: 8 })
    const browser = new Browser()

    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    const page = await browser.get('/login/challenge')
    expect(page.body.props).toMatchObject({ factor: 'totp', alternatives: [] })
    expect((await browser.post('/login/challenge/email-code/send')).status).toBe(404)

    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })).status).toBe(200)
  })

  test('an unverified account that registered with a password doesn\'t sign in by email, and is sent no code', async () => {
    const email = `register-${crypto.randomUUID()}@example.test`
    const password = 'saffron kettle orbit meadow'
    const browser = new Browser()

    const registered = await browser.post('/register', { name: 'Ada Example', email, password, password_confirmation: password })
    expect(registered.status).toBe(200)
    expect(registered.body.status).toBe('registration-received')

    expect((await browser.post('/login/email-code/send', { email })).status).toBe(200)

    // The verification link went out, and no code.
    const mail = await mailTo(email)
    expect(mail.length).toBeGreaterThan(0)
    await Bun.sleep(200)
    expect((await mailTo(email)).map(sent => sent.subject)).not.toContain(CODE_SUBJECT)

    const answer = await browser.post('/login/email-code', { code: '12345678' })
    expect(answer.status).toBe(422)
    expect(answer.body).toEqual({ message: expect.any(String), errors: { code: [expect.any(String)] }, reason: 'invalid_credentials' })
    expect(await signedIn(browser)).toBe(false)
  })

  test('nobody adds the code as an authenticator', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expect((await browser.post('/user/authenticators/email-code', {})).status).toBe(404)
  })

  test('signing up with a provider makes an account without a password and signs it in, as without email sign-in', async () => {
    const subject = `sign-up-${crypto.randomUUID()}`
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
