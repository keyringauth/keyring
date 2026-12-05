import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { baseUrl } from '../src/config'
import { RFC_3339, signedIn } from '../src/flows'
import { addEmailCode, CODE_SUBJECT, codeIn, createUser, linkIn, mailTo, type User } from '../src/hooks'

// An emailed code's sign-in link (`EmailCode::asExtraStep()->withLink()`):
// a "Sign in" button beside the code in a sign in's email. Opening it
// changes nothing. In the browser that started the sign in, its page posts
// the code, as typing it would; anywhere else, the page shows no code and
// signs nobody in.

const PAGE = '/login/challenge/email-code/link'

const url = (path: string) => baseUrl() + path

/** A user with a password and an emailed code. */
async function userWithEmailCode(): Promise<User> {
  const user = await createUser()
  await addEmailCode(user)

  return user
}

/**
 * The password, then a code sent: the link in its email, as a path and
 * query, and the code beside it.
 */
async function started(browser: Browser, user: User, count = 1): Promise<{ link: string, code: string }> {
  expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
  expect((await browser.post('/login/challenge/email-code/send')).status).toBe(200)

  const mail = (await mailTo(user.email, count)).filter(message => message.subject === CODE_SUBJECT)
  const latest = mail[mail.length - 1]!

  return { link: linkIn(latest, PAGE)!, code: codeIn(latest)! }
}

/** The page a link has nothing left to show on. */
const ENDED = { page: 'sign-in-link', props: { code: null, sameBrowser: false, url: null, expiresAt: null } }

describe('an emailed code\'s sign-in link', () => {
  test('comes in a sign in\'s email beside the code', async () => {
    const user = await userWithEmailCode()
    const { link, code } = await started(new Browser(), user)

    expect(link).toStartWith(`${PAGE}?token=`)
    expect(code).toMatch(/^\d{8}$/)

    const mail = (await mailTo(user.email)).find(message => message.subject === CODE_SUBJECT)

    expect(mail!.text).toContain(`Your verification code is ${code}`)
    expect(mail!.text).toContain('The button only works in the browser where you started signing in. Anywhere else, type the code in that browser instead.')
  })

  test('in another browser, the page shows no code and its button signs nobody in', async () => {
    const user = await userWithEmailCode()
    const browser = new Browser()
    const { link, code } = await started(browser, user)
    const elsewhere = new Browser()

    const page = await elsewhere.get(link)

    expect(page.status).toBe(200)
    expect(page.body).toEqual({
      page: 'sign-in-link',
      props: { code: null, sameBrowser: false, url: null, expiresAt: expect.stringMatching(RFC_3339) },
    })

    const pressed = await elsewhere.post(PAGE, { code })

    expect(pressed.status).toBe(422)
    expect(pressed.body).toMatchObject({ page: 'login', errors: { email: [expect.any(String)] } })
    expect(await signedIn(elsewhere)).toBe(false)

    // Opening it there used nothing up: the code still signs in where the
    // sign in started.
    expect((await browser.post('/login/challenge/email-code', { code })).status).toBe(200)
  })

  test('in the browser that started, the page\'s button signs in, once', async () => {
    const user = await userWithEmailCode()
    const browser = new Browser()
    const { link, code } = await started(browser, user)

    const page = await browser.get(link)

    expect(page.status).toBe(200)
    expect(page.body).toEqual({
      page: 'sign-in-link',
      props: { code, sameBrowser: true, url: PAGE, expiresAt: expect.stringMatching(RFC_3339) },
    })

    const pressed = await browser.post(PAGE, { code })

    expect(pressed.status).toBe(200)
    expect(pressed.body).toEqual({ status: 'authenticated', redirect: url('/dashboard'), alerts: [] })
    expect(await signedIn(browser)).toBe(true)

    expect((await browser.get(link)).body).toEqual(ENDED)
  })

  test('a wrong code from its button is a 422 on "code", as a typed one is', async () => {
    const user = await userWithEmailCode()
    const browser = new Browser()
    const { code } = await started(browser, user)

    const wrong = await browser.post(PAGE, { code: code === '00000000' ? '11111111' : '00000000' })

    expect(wrong.status).toBe(422)
    expect(wrong.body).toEqual({ message: expect.any(String), errors: { code: [expect.any(String)] }, reason: 'invalid_proof' })
    expect(await signedIn(browser)).toBe(false)
  })

  test('has ended once its code is replaced, or the browser starts signing in again', async () => {
    const user = await userWithEmailCode()
    const browser = new Browser()
    const { link, code } = await started(browser, user)

    expect((await browser.post('/login/challenge/email-code/send')).status).toBe(200)
    expect((await new Browser().get(link)).body).toEqual(ENDED)
    expect((await browser.post(PAGE, { code })).status).toBe(422)

    const again = new Browser()
    const second = await started(again, user, 3)

    expect((await again.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await again.get(second.link)).body).toEqual(ENDED)
  })

  test('a token Keyring didn\'t make opens the page with nothing on it', async () => {
    const page = await new Browser().get(`${PAGE}?token=not-a-link`)

    expect(page.status).toBe(200)
    expect(page.body).toEqual(ENDED)
  })

  test('isn\'t in the email that adds the address as a sign-in method', async () => {
    const user = await createUser()
    const browser = new Browser()
    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(200)

    expect((await browser.post('/user/authenticators/email-code')).status).toBe(200)

    const mail = (await mailTo(user.email)).find(message => message.subject === CODE_SUBJECT)

    expect(codeIn(mail!)).toMatch(/^\d{8}$/)
    expect(linkIn(mail!, PAGE)).toBeNull()
  })

  test('its page sends no Referer, and an Inertia press of its button loads the next page in full', async () => {
    const user = await userWithEmailCode()
    const browser = new Browser()
    const { link, code } = await started(browser, user)

    const page = await browser.inertia('GET', link)

    expect(page.status).toBe(200)
    expect(page.body.component).toBe('auth/sign-in-link')
    expect(page.headers.get('referrer-policy')).toBe('no-referrer')

    const pressed = await browser.inertia('POST', PAGE, { code }, { Referer: url(link) })

    expect(pressed.status).toBe(409)
    expect(pressed.headers.get('x-inertia-location')).toBe(url('/dashboard'))
  })
})
