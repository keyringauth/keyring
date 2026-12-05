import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { RFC_3339, signedIn, signInWithPassword } from '../src/flows'
import { addEmailCode, addTotp, codesTo, CODE_SUBJECT, createUser, latestCodeTo, mailTo, securityLog, type User } from '../src/hooks'

// Emailed codes (`email-code`): a step after the password, never a second
// factor. A code is only sent when the client asks for one, a new one
// replaces the last, it works once, and a sign in has five wrong guesses.

/** A user with a password and an emailed code. */
async function userWithEmailCode(): Promise<User> {
  const user = await createUser()
  await addEmailCode(user)

  return user
}

/** The password, which asks for the code next. */
async function passwordStep(browser: Browser, user: User) {
  const answer = await browser.post('/login', { email: user.email, password: user.password })

  expect(answer.status).toBe(202)
  expect(answer.body).toEqual({ status: 'challenge', page: 'challenge', redirect: expect.any(String) })
}

/** Ask for a code, and answer the one that arrives. */
async function sendCode(browser: Browser, user: User, path = '/login/challenge/email-code', count = 1): Promise<string> {
  const sent = await browser.post(`${path}/send`)

  expect(sent.status).toBe(200)

  return latestCodeTo(user.email, count)
}

/** The address as the page hints at it: its first character and domain. */
function hint(email: string): string {
  const [name, domain] = email.split('@')

  return `${name![0]}•••@${domain}`
}

describe('signing in with an emailed code', () => {
  test('the password asks for the code, and the page sends nothing by itself', async () => {
    const user = await userWithEmailCode()
    const browser = new Browser()
    await passwordStep(browser, user)

    const page = await browser.get('/login/challenge')

    expect(page.status).toBe(200)
    expect(page.body.props).toMatchObject({
      purpose: 'login',
      factor: 'email-code',
      authenticator: { factor: 'email-code', id: expect.any(String), name: 'Email', hint: hint(user.email) },
      challenge: { length: 8, sent: false, expiresAt: null },
      alternatives: [],
    })
    expect(await codesTo(user.email, 0)).toEqual([])
  })

  test('asking for a code emails one, and the right code signs in', async () => {
    const user = await userWithEmailCode()
    const browser = new Browser()
    await passwordStep(browser, user)

    const sent = await browser.post('/login/challenge/email-code/send')

    expect(sent.status).toBe(200)
    expect(sent.body).toEqual({ status: 'code-sent', message: expect.any(String) })

    const mail = (await mailTo(user.email)).filter(message => message.subject === CODE_SUBJECT)

    expect(mail).toHaveLength(1)

    const code = await latestCodeTo(user.email)

    expect(code).toMatch(/^\d{8}$/)

    const page = await browser.get('/login/challenge/email-code')

    expect(page.body.props.challenge).toEqual({ length: 8, sent: true, expiresAt: expect.stringMatching(RFC_3339) })

    const answer = await browser.post('/login/challenge/email-code', { code })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'authenticated', redirect: expect.any(String), alerts: [] })
    expect(await signedIn(browser)).toBe(true)

    // The code marked the method used.
    const renamed = await browser.patch(`/user/authenticators/${page.body.props.authenticator.id}`, { name: 'Inbox' })

    expect(renamed.status).toBe(200)
    expect(renamed.body.authenticator).toMatchObject({ factor: 'email-code', name: 'Inbox', lastUsedAt: expect.stringMatching(RFC_3339) })
  })

  test('a wrong code is a 422 on "code", and spaces and dashes in the right one are ignored', async () => {
    const user = await userWithEmailCode()
    const browser = new Browser()
    await passwordStep(browser, user)
    const code = await sendCode(browser, user)

    const wrong = await browser.post('/login/challenge/email-code', { code: code === '00000000' ? '11111111' : '00000000' })

    expect(wrong.status).toBe(422)
    expect(wrong.body).toEqual({ message: expect.any(String), errors: { code: [expect.any(String)] }, reason: 'invalid_proof' })
    expect(await signedIn(browser)).toBe(false)

    const right = await browser.post('/login/challenge/email-code', { code: `${code.slice(0, 4)} - ${code.slice(4)}` })

    expect(right.status).toBe(200)
  })

  test('a new code replaces the last, and a code works once', async () => {
    const user = await userWithEmailCode()
    const first = new Browser()
    await passwordStep(first, user)
    const old = await sendCode(first, user)
    const code = await sendCode(first, user, '/login/challenge/email-code', 2)

    expect((await first.post('/login/challenge/email-code', { code: old })).status).toBe(422)
    expect((await first.post('/login/challenge/email-code', { code })).status).toBe(200)

    // Another sign in has codes of its own: this one's is spent, and was
    // never its.
    const second = new Browser()
    await passwordStep(second, user)

    expect((await second.post('/login/challenge/email-code', { code })).status).toBe(422)
  })

  test('five wrong guesses end the sign in, and it has to start again', async () => {
    const user = await userWithEmailCode()
    const browser = new Browser()
    await passwordStep(browser, user)
    const code = await sendCode(browser, user)
    const wrong = code === '00000000' ? '11111111' : '00000000'

    for (let guess = 1; guess < 5; guess++) {
      const answer = await browser.post('/login/challenge/email-code', { code: wrong })

      expect(answer.status).toBe(422)
    }

    const last = await browser.post('/login/challenge/email-code', { code: wrong })

    expect(last.status).toBe(422)
    expect(last.body.errors.code).toEqual(['Too many wrong codes. Please start again.'])
    expect(last.body.reason).toBe('too_many_codes')

    // Not even the right code finishes it now: out of guesses, a minute on
    // so the account's five answers a minute don't refuse it first.
    browser.travel(61)
    const right = await browser.post('/login/challenge/email-code', { code })

    expect(right.status).toBe(422)
    expect(right.body.errors.code).toEqual(['Too many wrong codes. Please start again.'])
    expect(right.body.reason).toBe('too_many_codes')
    expect(await signedIn(browser)).toBe(false)

    const page = await browser.get('/login/challenge')

    expect(page.status).toBe(422)
    expect(page.body).toMatchObject({ page: 'login', errors: { email: [expect.any(String)] }, reason: 'too_many_codes' })
  })

  test('an account is sent three codes every ten minutes, however many times it starts again', async () => {
    const user = await userWithEmailCode()
    const first = new Browser()
    await passwordStep(first, user)

    expect((await first.post('/login/challenge/email-code/send')).status).toBe(200)
    expect((await first.post('/login/challenge/email-code/send')).status).toBe(200)

    const second = new Browser()
    await passwordStep(second, user)

    expect((await second.post('/login/challenge/email-code/send')).status).toBe(200)

    const refused = await second.post('/login/challenge/email-code/send')

    expect(refused.status).toBe(429)
    expect(refused.body).toEqual({ message: expect.any(String), errors: { code: [expect.any(String)] }, reason: 'throttled' })
    expect(await codesTo(user.email, 3)).toHaveLength(3)

    // Ten minutes on, a new sign in can be sent another.
    const later = new Browser().travel(10 * 60 + 1)
    await passwordStep(later, user)

    expect((await later.post('/login/challenge/email-code/send')).status).toBe(200)
  })

  test('sign ins from browsers nobody has signed in from can\'t use up the codes of the owner\'s own, which share one bucket', async () => {
    // Browsers the owner signed in from before codes were asked for: each
    // keeps its device cookie when it signs out.
    const user = await createUser()
    const phone = new Browser()
    const laptop = new Browser()

    for (const browser of [phone, laptop]) {
      await signInWithPassword(browser, user)
      expect((await browser.post('/logout')).status).toBe(204)
    }

    await addEmailCode(user)

    // Someone with the password but not the inbox uses up the account's
    // codes for every browser it doesn't know.
    for (let attempt = 1; attempt <= 3; attempt++) {
      const stranger = new Browser()
      await passwordStep(stranger, user)

      expect((await stranger.post('/login/challenge/email-code/send')).status).toBe(200)
    }

    const stranger = new Browser()
    await passwordStep(stranger, user)

    expect((await stranger.post('/login/challenge/email-code/send')).status).toBe(429)

    // The owner's browsers have three between them, and finish signing in.
    await passwordStep(phone, user)

    for (let send = 1; send <= 2; send++) {
      expect((await phone.post('/login/challenge/email-code/send')).status).toBe(200)
    }

    await passwordStep(laptop, user)
    const code = await sendCode(laptop, user, '/login/challenge/email-code', 6)

    expect((await laptop.post('/login/challenge/email-code', { code })).status).toBe(200)
    expect(await signedIn(laptop)).toBe(true)

    // One bucket, not one each: whoever can sign in can make more browsers known.
    expect((await phone.post('/login/challenge/email-code/send')).status).toBe(429)
  })

  test('asking for a code without a pending sign in is a 422 naming the login page', async () => {
    const browser = new Browser()

    const answer = await browser.post('/login/challenge/email-code/send')

    expect(answer.status).toBe(422)
    expect(answer.body).toMatchObject({ page: 'login', errors: { email: [expect.any(String)] } })
  })

  test('a factor that sends no codes, or a user without one, is a 404', async () => {
    const user = await createUser()
    await addTotp(user)
    const browser = new Browser()
    await passwordStep(browser, user)

    expect((await browser.post('/login/challenge/totp/send')).status).toBe(404)
    expect((await browser.post('/login/challenge/email-code/send')).status).toBe(404)
    expect(await codesTo(user.email, 0)).toEqual([])
  })

  test('beside a second factor it isn\'t asked for, nor offered instead', async () => {
    const user = await userWithEmailCode()
    await addTotp(user)
    const browser = new Browser()
    await passwordStep(browser, user)

    const page = await browser.get('/login/challenge')

    expect(page.body.props.factor).toBe('totp')
    expect(page.body.props.alternatives).toEqual([])
    expect((await browser.post('/login/challenge/email-code/send')).status).toBe(404)
  })
})

describe('adding and removing an emailed code', () => {
  test('a password-only account adds one with the code it\'s sent, without its password or recovery codes', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const begun = await browser.post('/user/authenticators/email-code', {})

    expect(begun.status).toBe(200)
    expect(begun.body).toEqual({
      status: 'enrollment-started',
      message: expect.any(String),
      factor: 'email-code',
      enrollment: { length: 8, sent: true },
    })

    const code = await latestCodeTo(user.email)
    const wrong = await browser.post('/user/authenticators/email-code/confirm', { code: code === '00000000' ? '11111111' : '00000000' })

    expect(wrong.status).toBe(422)
    expect(wrong.body.errors.code).toEqual(['That didn\'t work. Check it and try again.'])

    const added = await browser.post('/user/authenticators/email-code/confirm', { code })

    expect(added.status).toBe(200)
    expect(added.body).toEqual({
      status: 'authenticator-added',
      message: expect.any(String),
      authenticator: {
        factor: 'email-code',
        id: expect.any(String),
        name: 'Email',
        createdAt: expect.stringMatching(RFC_3339),
        lastUsedAt: null,
        hint: hint(user.email),
      },
    })

    const types = (await securityLog(user)).map(event => event.type)

    expect(types).toContain('authenticator_added')
    expect(types).not.toContain('recovery_codes_generated')

    // The next sign in asks for it.
    const next = new Browser()
    await passwordStep(next, user)

    expect((await next.get('/login/challenge')).body.props.factor).toBe('email-code')
  })

  test('five wrong codes stop the enrollment', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expect((await browser.post('/user/authenticators/email-code', {})).status).toBe(200)

    const code = await latestCodeTo(user.email)
    const wrong = code === '00000000' ? '11111111' : '00000000'

    for (let guess = 1; guess < 5; guess++) {
      expect((await browser.post('/user/authenticators/email-code/confirm', { code: wrong })).status).toBe(422)
    }

    const last = await browser.post('/user/authenticators/email-code/confirm', { code: wrong })

    expect(last.status).toBe(422)
    expect(last.body.errors.code).toEqual(['Too many wrong codes. Please try again in 15 minutes.'])
    expect(last.body.reason).toBe('too_many_codes')

    // Starting again keeps the count, so no code is sent for it. A minute
    // on: the form routes take six requests a minute.
    browser.travel(61)
    const again = await browser.post('/user/authenticators/email-code', {})

    expect(again.status).toBe(422)
    expect(again.body.errors.code).toEqual(['Too many wrong codes. Please try again in 15 minutes.'])
    expect(again.body.reason).toBe('too_many_codes')
    expect(await codesTo(user.email, 2)).toHaveLength(1)

    const types = (await securityLog(user)).map(event => event.type)

    expect(types.filter(type => type === 'enrollment_refused')).toHaveLength(5)
  })

  test('it can be removed without the password, and the next sign in is the password alone', async () => {
    const user = await createUser()
    const id = await addEmailCode(user)
    const browser = new Browser()
    await passwordStep(browser, user)
    const code = await sendCode(browser, user)
    expect((await browser.post('/login/challenge/email-code', { code })).status).toBe(200)

    const removed = await browser.delete(`/user/authenticators/${id}`)

    expect(removed.status).toBe(200)
    expect(removed.body).toEqual({ status: 'authenticator-removed', message: expect.any(String) })
    expect((await securityLog(user)).map(event => event.type)).toContain('authenticator_removed')

    await signInWithPassword(new Browser(), user)
  })
})

describe('confirming it\'s you with an emailed code', () => {
  test('a stale verification asks for the password and then the code', async () => {
    const user = await userWithEmailCode()
    const browser = new Browser()
    await passwordStep(browser, user)
    const code = await sendCode(browser, user)
    expect((await browser.post('/login/challenge/email-code', { code })).status).toBe(200)

    browser.travel(16 * 60)

    expect((await browser.delete('/user/sessions')).status).toBe(423)

    const first = await browser.get('/confirm')

    expect(first.body.props).toMatchObject({ purpose: 'confirm', factor: 'password' })
    expect((await browser.post('/confirm/password', { password: user.password })).status).toBe(202)

    const second = await browser.get('/confirm')

    expect(second.body.props).toMatchObject({
      purpose: 'confirm',
      factor: 'email-code',
      authenticator: { factor: 'email-code', hint: hint(user.email) },
      challenge: { length: 8, sent: false, expiresAt: null },
    })

    const again = await sendCode(browser, user, '/confirm/email-code', 2)
    const confirmed = await browser.post('/confirm/email-code', { code: again })

    expect(confirmed.status).toBe(200)
    expect(confirmed.body).toEqual({ status: 'authenticated', redirect: expect.any(String) })
    expect((await browser.delete('/user/sessions')).status).toBe(200)
  })
})
