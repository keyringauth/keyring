import { describe, expect, test } from 'bun:test'
import { Browser } from '../../src/browser'
import { emailSignIn, signInByEmail, signInWithPassword } from '../../src/flows'
import { createUser } from '../../src/hooks'

// The last login method with both on: an email sign-in is remembered as
// `email-code` and a password one as `password`, each replacing the other,
// and the login page gives either back, since it offers both.

const COOKIE = 'last_login_method'

/** The login page's lastLoginMethod for a browser holding this cookie. */
async function propFor(value: string): Promise<unknown> {
  const browser = new Browser()
  browser.cookies.set(COOKIE, { name: COOKIE, value: encodeURIComponent(value), httpOnly: false, secure: false, sameSite: 'lax', path: '/', domain: null })

  const page = await browser.get('/login')

  expect(page.status).toBe(200)

  return page.body.props.lastLoginMethod
}

describe.skipIf(!emailSignIn)('the last login method beside a password', () => {
  test('an email sign-in is remembered as email-code, and a password one as password', async () => {
    const user = await createUser()
    const browser = new Browser()

    const byEmail = await signInByEmail(browser, user.email)

    expect(byEmail.status).toBe(200)
    expect(byEmail.set[COOKIE]).toMatchObject({ value: 'email-code', httpOnly: false, sameSite: 'lax' })

    expect((await browser.post('/logout')).status).toBe(204)

    const byPassword = await signInWithPassword(browser, user)

    expect(byPassword.set[COOKIE]).toMatchObject({ value: 'password' })
  })

  test('the login page gives back either one', async () => {
    expect(await propFor('email-code')).toBe('email-code')
    expect(await propFor('password')).toBe('password')
  })
})
