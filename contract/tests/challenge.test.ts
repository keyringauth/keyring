import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, RFC_3339, signedIn } from '../src/flows'
import { addRecoveryCodes, addTotp, createUser } from '../src/hooks'

// A user with an authenticator app: a right password is only the first
// step, and the challenge page asks for the rest.

async function userWithTotp() {
  const user = await createUser()
  const { secret } = await addTotp(user)
  const codes = await addRecoveryCodes(user)

  return { user, secret, codes }
}

async function passwordStep(browser: Browser, user: { email: string, password: string }) {
  const answer = await browser.post('/login', { email: user.email, password: user.password })

  expect(answer.status).toBe(202)

  return answer
}

describe('a password, then a second factor', () => {
  test('a right password answers 202 naming the challenge page, and isn\'t signed in yet', async () => {
    const { user } = await userWithTotp()
    const browser = new Browser()

    const answer = await passwordStep(browser, user)

    expect(answer.body).toEqual({ status: 'challenge', page: 'challenge', redirect: expect.any(String) })
    expect(await signedIn(browser)).toBe(false)
  })

  test('the challenge page shows the default factor, with the others as alternatives', async () => {
    const { user } = await userWithTotp()
    const browser = new Browser()
    await passwordStep(browser, user)

    const page = await browser.get('/login/challenge')

    expect(page.status).toBe(200)
    expect(page.body.page).toBe('challenge')
    expect(page.body.props).toMatchObject({
      purpose: 'login',
      factor: 'totp',
      authenticator: { factor: 'totp', id: expect.any(String), name: expect.any(String) },
      canTrustDevice: expect.any(Boolean),
      expiresAt: expect.stringMatching(RFC_3339),
    })
    expect(page.body.props).toHaveProperty('challenge')
    expect(page.body.props.alternatives).toEqual([
      { factor: 'recovery', id: expect.any(String), name: expect.any(String), remaining: 8, replace: false },
    ])
  })

  test('a right code signs in', async () => {
    const { user, secret } = await userWithTotp()
    const browser = new Browser()
    await passwordStep(browser, user)

    const answer = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'authenticated', redirect: expect.any(String), alerts: [] })
    expect(await signedIn(browser)).toBe(true)
  })

  test('a wrong code is a 422 on "code", and the sign in can go on', async () => {
    const { user, secret } = await userWithTotp()
    const browser = new Browser()
    await passwordStep(browser, user)

    const wrong = await browser.post('/login/challenge/totp', { code: '000000' })

    expect(wrong.status).toBe(422)
    expect(wrong.body).toEqual({ message: expect.any(String), errors: { code: [expect.any(String)] }, reason: 'invalid_proof' })
    expect(await signedIn(browser)).toBe(false)

    const right = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })

    expect(right.status).toBe(200)
    expect(await signedIn(browser)).toBe(true)
  })

  test('a code works once', async () => {
    const { user, secret } = await userWithTotp()
    const first = new Browser()
    const second = new Browser()
    await passwordStep(first, user)
    await passwordStep(second, user)
    const code = await codeFor(first, secret)

    expect((await first.post('/login/challenge/totp', { code })).status).toBe(200)

    const again = await second.post('/login/challenge/totp', { code })

    expect(again.status).toBe(422)
    expect(again.body.errors).toHaveProperty('code')
  })

  test('a recovery code can be given instead, from the alternative\'s own page', async () => {
    const { user, codes } = await userWithTotp()
    const browser = new Browser()
    await passwordStep(browser, user)

    const page = await browser.get('/login/challenge/recovery')

    expect(page.status).toBe(200)
    expect(page.body.props).toMatchObject({ purpose: 'login', factor: 'recovery', authenticator: { factor: 'recovery', remaining: 8 } })
    expect(page.body.props.alternatives).toContainEqual(expect.objectContaining({ factor: 'totp' }))

    const answer = await browser.post('/login/challenge/recovery', { code: codes[0] })

    expect(answer.status).toBe(200)
    expect(answer.body.status).toBe('authenticated')
    expect(await signedIn(browser)).toBe(true)
  })

  test('a recovery code works once, and the rest count down', async () => {
    const { user, codes } = await userWithTotp()
    const first = new Browser()
    await passwordStep(first, user)
    expect((await first.post('/login/challenge/recovery', { code: codes[0] })).status).toBe(200)

    const second = new Browser()
    await passwordStep(second, user)
    const again = await second.post('/login/challenge/recovery', { code: codes[0] })

    expect(again.status).toBe(422)
    expect(again.body).toEqual({ message: expect.any(String), errors: { code: [expect.any(String)] }, reason: 'invalid_proof' })

    const page = await second.get('/login/challenge/recovery')

    expect(page.body.props.authenticator.remaining).toBe(7)
  })

  test('a recovery code imported as a bcrypt hash works once, beside the new ones', async () => {
    const imported = ['aBcDeFgHi1-JkLmNoPqR2', 'sTuVwXyZa3-bCdEfGhIj4', 'kLmNoPqRs5 tUvWxYzAb6'] as const
    const user = await createUser()
    await addTotp(user)
    const codes = await addRecoveryCodes(user, {
      // As PHP writes bcrypt, and as other languages do.
      hashes: await Promise.all(imported.map(async (code, index) =>
        ['$2y$', '$2a$', '$2b$'][index] + (await Bun.password.hash(code, { algorithm: 'bcrypt', cost: 4 })).slice(4))),
    })

    const first = new Browser()
    await passwordStep(first, user)
    for (const wrong of ['aBcDeFgHi1-JkLmNoPqR3', imported[0].toLowerCase(), imported[0].replace('-', ''), imported[2].replace(' ', '')]) {
      const answer = await first.post('/login/challenge/recovery', { code: wrong })

      expect(answer.status).toBe(422)
      expect(answer.body).toEqual({ message: expect.any(String), errors: { code: [expect.any(String)] }, reason: 'invalid_proof' })
    }
    expect((await first.post('/login/challenge/recovery', { code: imported[0] })).body.status).toBe('authenticated')

    const second = new Browser()
    await passwordStep(second, user)
    expect((await second.post('/login/challenge/recovery', { code: imported[0] })).status).toBe(422)
    expect((await second.get('/login/challenge/recovery')).body.props.authenticator.remaining).toBe(10)

    for (const code of [codes[0], imported[1], imported[2]]) {
      const browser = new Browser()
      await passwordStep(browser, user)

      expect((await browser.post('/login/challenge/recovery', { code })).status).toBe(200)
      expect(await signedIn(browser)).toBe(true)
    }
  })

  test('two requests with one imported recovery code at once sign in one browser', async () => {
    const code = 'aBcDeFgHi1-JkLmNoPqR2'
    const user = await createUser()
    await addTotp(user)
    await addRecoveryCodes(user, { hashes: [await Bun.password.hash(code, { algorithm: 'bcrypt', cost: 4 })] })
    const browsers = [new Browser(), new Browser()]
    for (const browser of browsers) {
      await passwordStep(browser, user)
    }

    const answers = await Promise.all(browsers.map(browser => browser.post('/login/challenge/recovery', { code })))

    expect(answers.map(answer => answer.status).sort()).toEqual([200, 422])
  })

  test('the challenge without a password first is a 422 that names the login page', async () => {
    const browser = new Browser()

    const page = await browser.get('/login/challenge')

    expect(page.status).toBe(422)
    expect(page.body).toEqual({ message: expect.any(String), errors: { email: [expect.any(String)] }, page: 'login', redirect: expect.any(String), reason: 'expired' })

    const answer = await browser.post('/login/challenge/totp', { code: '123456' })

    expect(answer.status).toBe(422)
    expect(answer.body.page).toBe('login')
  })
})
