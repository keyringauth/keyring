import { describe, expect, test } from 'bun:test'
import { Browser } from '../../src/browser'
import { passwordless, signInByEmail } from '../../src/flows'
import { createUser } from '../../src/hooks'

// The last login method in an app without passwords: an email sign-in is
// remembered as `email-code`, which the login page gives back, and a
// `password` cookie left from before counts for nothing, since the page
// no longer offers a password.

const COOKIE = 'last_login_method'

/** The login page's lastLoginMethod for a browser holding this cookie. */
async function propFor(value: string): Promise<unknown> {
  const browser = new Browser()
  browser.cookies.set(COOKIE, { name: COOKIE, value: encodeURIComponent(value), httpOnly: false, secure: false, sameSite: 'lax', path: '/', domain: null })

  const page = await browser.get('/login')

  expect(page.status).toBe(200)

  return page.body.props.lastLoginMethod
}

describe.skipIf(!passwordless)('the last login method without passwords', () => {
  test('an email sign-in is remembered as email-code, and the login page gives it back', async () => {
    const user = await createUser()
    const browser = new Browser()

    const answer = await signInByEmail(browser, user.email)

    expect(answer.status).toBe(200)
    expect(answer.set[COOKIE]).toMatchObject({ value: 'email-code', httpOnly: false, sameSite: 'lax' })
    expect(await propFor('email-code')).toBe('email-code')
  })

  test('a password the page no longer offers is null', async () => {
    expect(await propFor('password')).toBeNull()
  })
})
