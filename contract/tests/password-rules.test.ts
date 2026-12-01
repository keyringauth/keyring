import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, signInWithPassword } from '../src/flows'
import { addTotp, createUser, type User } from '../src/hooks'

// The rules for a new password, as both contract apps' actions take them
// from Keyring (the PHP package's PasswordRules): every message on
// `password`, in the same order. Registration has no user yet, so the name
// and address given count as the user's words; a change counts the user's
// own, and their second factor.

const MIN = 'The password field must be at least 15 characters.'
const CONFIRMATION = 'The password field confirmation does not match.'
const COMMON = 'That password is too common. Choose another.'
const CONTEXT = 'Your password can\'t be made up of your name, your email address or the name of this site. Add some words of your own.'

function newAddress(): string {
  return `rules-${crypto.randomUUID()}@example.test`
}

function register(password: string, extra: Record<string, unknown> = {}) {
  return new Browser().post('/register', { name: 'Jordan Rivers', email: newAddress(), password, password_confirmation: password, ...extra })
}

function change(user: User, password: string) {
  return { current_password: user.password, password, password_confirmation: password }
}

describe('a new password', () => {
  test('one too short, and typed differently the second time, is refused for both, the confirmation first', async () => {
    const answer = await register('short', { password_confirmation: 'shorter' })

    expect(answer.status).toBe(422)
    expect(answer.body.errors.password).toEqual([CONFIRMATION, MIN])
    expect(answer.body.message).toBe(`${CONFIRMATION} (and 1 more error)`)
  })

  test('one of the most common passwords is refused, whatever its case', async () => {
    const answer = await register('1QAZ2WSX3EDC4RFV')

    expect(answer.status).toBe(422)
    expect(answer.body.errors.password).toEqual([COMMON])
  })

  test('one made up of the name and address given at registration is refused', async () => {
    const answer = await register('jordan-rivers-2026')

    expect(answer.status).toBe(422)
    expect(answer.body.errors.password).toEqual([CONTEXT])
    expect((await register('jordan rides a blue bicycle')).status).toBe(200)
  })

  test('one made up of the user\'s own name is refused when they change it', async () => {
    const user = await createUser({ name: 'Morgan Fairweather' })
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const answer = await browser.put('/user/password', change(user, 'Fairweather Morgan 99'))

    expect(answer.status).toBe(422)
    expect(answer.body.errors.password).toEqual([CONTEXT])
  })

  test('one bcrypt can\'t take is refused on a change with every rule it breaks', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const answer = await browser.put('/user/password', change(user, 'x'.repeat(130)))

    expect(answer.status).toBe(422)
    expect(answer.body.errors.password).toEqual([
      'The password field must not be greater than 128 characters.',
      'The password is too long. It can take up 72 bytes: that\'s 72 plain letters, digits and symbols, and fewer with accented letters, other alphabets or emoji.',
    ])
  })

  test('a user with a second factor may choose a shorter one, and one without may not', async () => {
    const alone = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, alone)

    const refused = await browser.put('/user/password', change(alone, 'qz7vbn3k9x'))

    expect(refused.status).toBe(422)
    expect(refused.body.errors.password).toEqual([MIN])

    const user = await createUser()
    const { secret } = await addTotp(user)
    const withFactor = new Browser()
    expect((await withFactor.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await withFactor.post('/login/challenge/totp', { code: await codeFor(withFactor, secret) })).status).toBe(200)

    expect((await withFactor.put('/user/password', change(user, 'qz7vbn3k9x'))).status).toBe(200)
  })
})
