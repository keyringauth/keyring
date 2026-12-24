import { describe, expect, test } from 'bun:test'
import { Browser } from '../../src/browser'
import { passwordless, signInByEmail, signedIn } from '../../src/flows'
import { createUser } from '../../src/hooks'

// An app with no password factor: nobody signs in with a password, and the
// routes that would save one nobody can use are gone, a reset among them,
// since it would also unlink every identity provider, which may be the
// user's only way in.

describe.skipIf(!passwordless)('an app without passwords', () => {
  test('the login page offers no password and no reset, and says email sign-in is on', async () => {
    const answer = await new Browser().get('/login')

    expect(answer.status).toBe(200)
    expect(answer.body.props).toMatchObject({
      canResetPassword: false,
      canSignInWithPassword: false,
      canRegister: true,
      emailSignIn: { length: 8, sent: false, expiresAt: null },
    })
  })

  test('signing in with a password is a 404', async () => {
    const user = await createUser()

    expect(user.password).toBeNull()
    expect((await new Browser().post('/login', { email: user.email, password: 'correct horse battery staple' })).status).toBe(404)
  })

  test('the reset routes are a 404', async () => {
    const browser = new Browser()

    expect((await browser.get('/forgot-password')).status).toBe(404)
    expect((await browser.post('/forgot-password', { email: 'someone@example.test' })).status).toBe(404)
    expect((await browser.get('/reset-password/some-token')).status).toBe(404)
    expect((await browser.post('/reset-password', { token: 'some-token', email: 'someone@example.test', password: 'saffron kettle orbit meadow', password_confirmation: 'saffron kettle orbit meadow' })).status).toBe(404)
  })

  test('setting and removing a password are a 404 for a guest too', async () => {
    const browser = new Browser()

    expect((await browser.put('/user/password', { password: 'saffron kettle orbit meadow', password_confirmation: 'saffron kettle orbit meadow' })).status).toBe(404)
    expect((await browser.delete('/user/password', { current_password: 'anything' })).status).toBe(404)
  })

  test('setting and removing a password are a 404 for a session that would need a fresh verification', async () => {
    const user = await createUser()
    const browser = new Browser()
    expect((await signInByEmail(browser, user.email)).status).toBe(200)

    browser.travel(16 * 60)

    expect((await browser.put('/user/password', { password: 'saffron kettle orbit meadow', password_confirmation: 'saffron kettle orbit meadow' })).status).toBe(404)
    expect((await browser.delete('/user/password', { current_password: 'anything' })).status).toBe(404)
  })

  test('setting and removing a password are a 404', async () => {
    const user = await createUser()
    const browser = new Browser()
    expect((await signInByEmail(browser, user.email)).status).toBe(200)
    expect(await signedIn(browser)).toBe(true)

    expect((await browser.put('/user/password', { password: 'saffron kettle orbit meadow', password_confirmation: 'saffron kettle orbit meadow' })).status).toBe(404)
    expect((await browser.delete('/user/password', { current_password: 'anything' })).status).toBe(404)
  })
})
