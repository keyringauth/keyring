import { describe, expect, test } from 'bun:test'
import { Browser } from '../../src/browser'
import { baseUrl } from '../../src/config'
import { codeFor, passwordless, RFC_3339, signInByEmail, signedIn } from '../../src/flows'
import { addTotp, CODE_SUBJECT, codeIn, codesTo, createUser, latestCodeTo, linkIn, mailTo, securityLog, sessionRecords, type SentMail } from '../../src/hooks'
import { VirtualPasskey } from '../../src/passkey'

// Signing in with a code emailed to the account's address
// (`EmailCode::asSignIn()->withLink()`): asked for by address, answered the
// same whether or not the address has an account, then typed (or its link
// pressed) in the browser that asked. An AAL1 sign-in, after which the
// policy can still ask for a second factor.

const LINK = '/login/challenge/email-code/link'

function unknownAddress(): string {
  return `nobody-${crypto.randomUUID()}@example.test`
}

function expectSent(answer: { status: number, body: any }) {
  expect(answer.status).toBe(200)
  expect(answer.body).toEqual({ status: 'code-sent', message: expect.any(String) })
}

function expectWrong(answer: { status: number, body: any }) {
  expect(answer.status).toBe(422)
  expect(answer.body).toEqual({ message: expect.any(String), errors: { code: [expect.any(String)] }, reason: 'invalid_credentials' })
}

/** The email with this subject sent to an address, waiting for it. */
async function mailed(email: string, subject: string): Promise<SentMail> {
  for (let attempt = 0; attempt < 40; attempt++) {
    const found = (await mailTo(email)).find(sent => sent.subject === subject)

    if (found !== undefined) {
      return found
    }

    await Bun.sleep(50)
  }

  throw new Error(`No email "${subject}" arrived at ${email}.`)
}

/** The path of the link in an email change's email that confirms it. */
function emailChangeLink(mail: SentMail): string {
  const body = `${mail.text ?? ''}\n${mail.html ?? ''}`

  for (const match of body.matchAll(/https?:\/\/[^\s"'<>)\]]+/g)) {
    const url = new URL(match[0].replaceAll('&amp;', '&'))

    if (url.pathname.startsWith('/email-changes/') && url.pathname.includes('/confirm/')) {
      return url.pathname
    }
  }

  throw new Error(`The email "${mail.subject}" has no link to confirm the change.`)
}

function expectStartAgain(answer: { status: number, body: any }, reason: string) {
  expect(answer.status).toBe(422)
  expect(answer.body).toEqual({
    message: expect.any(String),
    errors: { email: [expect.any(String)] },
    page: 'login',
    redirect: baseUrl() + '/login',
    reason,
  })
}

describe.skipIf(!passwordless)('signing in with an emailed code', () => {
  test('a code sent to the address signs in', async () => {
    const user = await createUser()
    const browser = new Browser()

    expectSent(await browser.post('/login/email-code/send', { email: user.email }))

    const answer = await browser.post('/login/email-code', { code: await latestCodeTo(user.email) })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'authenticated', redirect: baseUrl() + '/dashboard', alerts: [] })
    expect(await signedIn(browser)).toBe(true)
    expect((await securityLog(user)).map(event => event.type)).toContain('signed_in')
  })

  test('an address is matched however it\'s typed', async () => {
    const user = await createUser()
    const browser = new Browser()

    expectSent(await browser.post('/login/email-code/send', { email: `  ${user.email.toUpperCase()} ` }))
    expect((await browser.post('/login/email-code', { code: await latestCodeTo(user.email) })).status).toBe(200)
  })

  test('an address with no account gets the same answer, and nothing is sent', async () => {
    const email = unknownAddress()

    expectSent(await new Browser().post('/login/email-code/send', { email }))

    expect(await mailTo(email)).toEqual([])
  })

  test('the login page says a code was sent, for any address', async () => {
    const browser = new Browser()
    await browser.post('/login/email-code/send', { email: unknownAddress() })

    const page = await browser.get('/login')

    expect(page.body.props.emailSignIn).toEqual({ length: 8, sent: true, expiresAt: expect.stringMatching(RFC_3339) })
  })

  test('the address is required', async () => {
    const answer = await new Browser().post('/login/email-code/send', {})

    expect(answer.status).toBe(422)
    expect(answer.body.errors.email).toEqual([expect.any(String)])
  })

  test('a wrong code is refused, as a code for an address with no account is', async () => {
    const user = await createUser()
    const known = new Browser()
    const unknown = new Browser()
    await known.post('/login/email-code/send', { email: user.email })
    await unknown.post('/login/email-code/send', { email: unknownAddress() })
    const code = await latestCodeTo(user.email)
    const wrong = code === '00000000' ? '11111111' : '00000000'

    expectWrong(await known.post('/login/email-code', { code: wrong }))
    expectWrong(await unknown.post('/login/email-code', { code }))
    expect(await signedIn(unknown)).toBe(false)

    // The wrong guess used nothing up.
    expect((await known.post('/login/email-code', { code })).status).toBe(200)
  })

  test('five wrong guesses end it, for an address with an account or without', async () => {
    const user = await createUser()

    for (const email of [user.email, unknownAddress()]) {
      const browser = new Browser()
      await browser.post('/login/email-code/send', { email })

      for (let guess = 0; guess < 5; guess++) {
        expectWrong(await browser.post('/login/email-code', { code: `1234567${guess}` }))
      }

      expectStartAgain(await browser.post('/login/email-code', { code: '12345670' }), 'too_many_codes')
      expectStartAgain(await browser.post('/login/email-code', { code: '12345670' }), 'expired')
    }
  })

  test('asking again after five wrong guesses starts a new sign-in, whose code signs in at once', async () => {
    const user = await createUser()
    const browser = new Browser()
    await browser.post('/login/email-code/send', { email: user.email })
    const first = await latestCodeTo(user.email)
    const wrong = first === '00000000' ? '11111111' : '00000000'

    for (let guess = 0; guess < 5; guess++) {
      expectWrong(await browser.post('/login/email-code', { code: wrong }))
    }

    // Within the same minute: the guesses are capped for the sign-in and
    // the address, never under the account's own sign-in limits.
    expectSent(await browser.post('/login/email-code/send', { email: user.email }))
    const answer = await browser.post('/login/email-code', { code: await latestCodeTo(user.email, 2) })

    expect(answer.status).toBe(200)
    expect(answer.body.status).toBe('authenticated')
  })

  test('asking again after five wrong guesses starts a new sign-in for an address with no account too', async () => {
    const email = unknownAddress()
    const browser = new Browser()
    await browser.post('/login/email-code/send', { email })

    for (let guess = 0; guess < 5; guess++) {
      expectWrong(await browser.post('/login/email-code', { code: `1234567${guess}` }))
    }

    expectSent(await browser.post('/login/email-code/send', { email }))
    expectWrong(await browser.post('/login/email-code', { code: '12345670' }))
  })

  test('the code is checked for shape first, and a missing one is no guess', async () => {
    const missing = await new Browser().post('/login/email-code', {})

    expect(missing.status).toBe(422)
    expect(missing.body).toEqual({ message: expect.any(String), errors: { code: [expect.any(String)] } })

    const email = unknownAddress()
    const browser = new Browser()
    await browser.post('/login/email-code/send', { email })

    for (let guess = 0; guess < 5; guess++) {
      expectWrong(await browser.post('/login/email-code', { code: `1234567${guess}` }))
      expect((await browser.post('/login/email-code', { code: '' })).body.errors.code).toEqual([expect.any(String)])
    }

    expect((await browser.post('/login/email-code', { code: 'x'.repeat(33) })).body.errors.code).toEqual([expect.any(String)])
    expectStartAgain(await browser.post('/login/email-code', { code: '12345670' }), 'too_many_codes')
  })

  test('without asking for a code first, there\'s nothing to type it for', async () => {
    expectStartAgain(await new Browser().post('/login/email-code', { code: '12345678' }), 'expired')
  })

  test('a code works once', async () => {
    const user = await createUser()
    const browser = new Browser()
    await browser.post('/login/email-code/send', { email: user.email })
    const code = await latestCodeTo(user.email)

    expect((await browser.post('/login/email-code', { code })).status).toBe(200)
    expect((await browser.post('/logout')).status).toBe(204)

    expectStartAgain(await browser.post('/login/email-code', { code }), 'expired')
  })

  test('a new code replaces the last', async () => {
    const user = await createUser()
    const browser = new Browser()
    await browser.post('/login/email-code/send', { email: user.email })
    const first = await latestCodeTo(user.email)
    await browser.post('/login/email-code/send', { email: user.email })
    const second = await latestCodeTo(user.email, 2)

    if (first !== second) {
      expectWrong(await browser.post('/login/email-code', { code: first }))
    }

    expect((await browser.post('/login/email-code', { code: second })).status).toBe(200)
  })

  test('a code is good for its browser only', async () => {
    const user = await createUser()
    await new Browser().post('/login/email-code/send', { email: user.email })

    const elsewhere = new Browser()
    await elsewhere.post('/login/email-code/send', { email: unknownAddress() })

    expectWrong(await elsewhere.post('/login/email-code', { code: await latestCodeTo(user.email) }))
  })

  test('an address is sent three codes in ten minutes, and the fourth ask is refused, with an account or without', async () => {
    const user = await createUser()

    for (const email of [user.email, unknownAddress()]) {
      const browser = new Browser()

      for (let ask = 0; ask < 3; ask++) {
        expectSent(await browser.post('/login/email-code/send', { email }))
      }

      const refused = await browser.post('/login/email-code/send', { email })

      expect(refused.status).toBe(429)
      expect(refused.body).toMatchObject({ errors: { email: [expect.any(String)] }, reason: 'throttled' })
    }

    expect(await codesTo(user.email, 3)).toHaveLength(3)
  })

  test('someone the app keeps out is sent nothing, and gets the same answer', async () => {
    const user = await createUser({ name: 'Banished Ben' })
    const browser = new Browser()

    expectSent(await browser.post('/login/email-code/send', { email: user.email }))

    expect(await mailTo(user.email)).toEqual([])
  })

  test('the policy still asks for a second factor after it, which alone counts', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user, { addedDaysAgo: 8 })
    const browser = new Browser()

    const answer = await signInByEmail(browser, user.email)

    expect(answer.status).toBe(202)
    expect(answer.body).toMatchObject({ status: 'challenge', page: 'challenge' })

    const page = await browser.get('/login/challenge')
    expect(page.body.props.factor).toBe('totp')

    const done = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })
    expect(done.status).toBe(200)
    expect(done.body.status).toBe('authenticated')

    // The code isn't a factor, so the app's code is the only one: AAL1.
    expect((await browser.get('/contract/aal2')).status).not.toBe(200)
  })

  test('with a passkey that verifies the user after it, the session is AAL2', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user, { addedDaysAgo: 8 })
    const browser = new Browser()

    const answer = await signInByEmail(browser, user.email)

    expect(answer.status).toBe(202)

    const page = await browser.get('/login/challenge/passkey')
    expect(page.body.props.factor).toBe('passkey')

    const done = await browser.post('/login/challenge/passkey', { credential: await passkey.assert(page.body.props.challenge.options) })
    expect(done.status).toBe(200)
    expect(done.body.status).toBe('authenticated')

    // The passkey is two factors alone; the code adds nothing, and takes nothing away.
    expect((await browser.get('/contract/aal2')).status).toBe(200)
  })

  test('the email carries a link that signs in from the browser that asked', async () => {
    const user = await createUser()
    const browser = new Browser()
    await browser.post('/login/email-code/send', { email: user.email })
    const mail = (await mailTo(user.email)).find(message => message.subject === CODE_SUBJECT)!
    const link = linkIn(mail, LINK)!
    const code = codeIn(mail)!

    // Anywhere else, the page shows no code.
    expect((await new Browser().get(link)).body).toEqual({
      page: 'sign-in-link',
      props: { code: null, sameBrowser: false, url: null, expiresAt: expect.stringMatching(RFC_3339) },
    })

    const page = await browser.get(link)
    expect(page.body).toEqual({
      page: 'sign-in-link',
      props: { code, sameBrowser: true, url: LINK, expiresAt: expect.stringMatching(RFC_3339) },
    })

    const pressed = await browser.post(LINK, { code })

    expect(pressed.status).toBe(200)
    expect(pressed.body).toEqual({ status: 'authenticated', redirect: baseUrl() + '/dashboard', alerts: [] })
  })

  test('a code, and its link, sent before the address changed don\'t sign in', async () => {
    const user = await createUser()
    const here = new Browser()
    expect((await signInByEmail(here, user.email)).status).toBe(200)

    // Asked for in two browsers, one to type the code and one to press the link.
    const typing = new Browser()
    const pressing = new Browser()
    expectSent(await typing.post('/login/email-code/send', { email: user.email }))
    const typed = await latestCodeTo(user.email, 2)
    expectSent(await pressing.post('/login/email-code/send', { email: user.email }))
    const pressed = await latestCodeTo(user.email, 3)
    const link = linkIn((await mailTo(user.email, 3)).filter(sent => sent.subject === CODE_SUBJECT).at(-1)!, LINK)!
    expect((await pressing.get(link)).body.props).toMatchObject({ code: pressed, sameBrowser: true })

    // The signed-in browser moves the account to another address, confirmed
    // from both.
    const email = `moved-${crypto.randomUUID()}@example.test`
    expect((await here.post('/user/email', { email })).status).toBe(200)
    const press = async (sent: SentMail) => {
      const page = await here.get(emailChangeLink(sent))
      return await here.post(page.body.props.url, { token: page.body.props.token })
    }
    await press(await mailed(email, 'Confirm your new email address'))
    expect((await press(await mailed(user.email, 'Your email address is being changed'))).body.status).toBe('email-changed')
    const before = (await sessionRecords({ email })).length

    expectWrong(await typing.post('/login/email-code', { code: typed }))
    expectWrong(await pressing.post(LINK, { code: pressed }))

    expect(await signedIn(typing)).toBe(false)
    expect(await signedIn(pressing)).toBe(false)
    expect((await sessionRecords({ email })).length).toBe(before)
  })

  test('the code confirms a change, as a step-up', async () => {
    const user = await createUser()
    const browser = new Browser()
    expect((await signInByEmail(browser, user.email)).status).toBe(200)

    browser.travel(16 * 60)

    expect((await browser.delete('/user/sessions')).status).toBe(423)

    const page = await browser.get('/confirm')
    expect(page.body.props).toMatchObject({ factor: 'email-code', authenticator: { factor: 'email-code', id: null, hint: expect.any(String) } })

    expect((await browser.post('/confirm/email-code/send')).status).toBe(200)

    const confirmed = await browser.post('/confirm/email-code', { code: await latestCodeTo(user.email, 2) })
    expect(confirmed.status).toBe(200)
    expect(confirmed.body.status).toBe('authenticated')

    expect((await browser.delete('/user/sessions')).status).toBe(200)
  })
})
