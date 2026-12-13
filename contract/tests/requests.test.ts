import { describe, expect, test } from 'bun:test'
import { Browser, CLOCK_HEADER } from '../src/browser'
import { expectCsrfRefused, sessionCookie, signedIn } from '../src/flows'
import { createUser } from '../src/hooks'

// How a headless client talks to Keyring at all: JSON pages, the XSRF
// cookie it echoes as a header, and the session cookie it can't read.

describe('pages as json', () => {
  test('the login page answers with its name and the props the frontend renders it from', async () => {
    const answer = await new Browser().get('/login')

    expect(answer.status).toBe(200)
    expect(answer.headers.get('content-type')).toContain('application/json')
    expect(answer.body).toEqual({
      page: 'login',
      props: {
        canResetPassword: expect.any(Boolean),
        canRegister: expect.any(Boolean),
        canSignInWithPassword: true,
        emailSignIn: null,
        status: null,
        providers: expect.any(Array),
        lastLoginMethod: null,
      },
    })
  })

  test('keyring\'s answers are kept out of caches and frames', async () => {
    const answer = await new Browser().get('/login')

    expect(answer.headers.get('cache-control')).toContain('no-store')
    expect(answer.headers.get('x-frame-options')).toBe('DENY')
    expect(answer.headers.get('referrer-policy')).toBe('same-origin')
    expect(answer.headers.get('x-content-type-options')).toBe('nosniff')
  })
})

describe('cookies and csrf', () => {
  test('the first answer sets a session cookie scripts can\'t read and an xsrf cookie they can', async () => {
    const answer = await new Browser().get('/login')
    const session = answer.set[sessionCookie()]
    const xsrf = answer.set['XSRF-TOKEN']

    expect(session).toMatchObject({ httpOnly: true, sameSite: 'lax' })
    expect(xsrf).toMatchObject({ httpOnly: false, sameSite: 'lax' })
    expect(xsrf!.value).not.toBe('')
  })

  test('a post without the xsrf token is refused as a csrf failure, and signs nobody in', async () => {
    const user = await createUser()
    const browser = new Browser()

    await browser.get('/login')
    const answer = await browser.send('POST', '/login', { email: user.email, password: user.password })

    expectCsrfRefused(answer)
    expect(answer.body).toEqual({ message: expect.any(String) })
    expect(await signedIn(browser)).toBe(false)
  })

  test('a post with a token that isn\'t the cookie\'s is refused too', async () => {
    const user = await createUser()
    const browser = new Browser()

    await browser.get('/login')
    const answer = await browser.post('/login', { email: user.email, password: user.password }, { 'X-XSRF-TOKEN': 'not-the-token' })

    expectCsrfRefused(answer)
    expect(await signedIn(browser)).toBe(false)
  })
})

describe('csrf is bound to the session', () => {
  test('another browser\'s token, sent as both cookie and header, is refused', async () => {
    const user = await createUser()
    const first = new Browser()
    const second = new Browser()

    await first.get('/login')
    await second.get('/login')

    // The token is valid, for the first browser's session.
    second.cookies.set('XSRF-TOKEN', { ...first.cookies.get('XSRF-TOKEN')! })

    const answer = await second.post('/login', { email: user.email, password: user.password })

    expectCsrfRefused(answer)
    expect(await signedIn(second)).toBe(false)
  })
})

describe('the clock header', () => {
  test('takes a plain whole number of seconds', async () => {
    for (const seconds of ['0', '960', '999999999']) {
      expect((await new Browser().get('/login', { [CLOCK_HEADER]: seconds })).status).toBe(200)
    }
  })

  test('anything else is a 400', async () => {
    for (const seconds of ['960.5', '-5', '+960', '1e3', '', '0x10', 'soon', '1000000000']) {
      expect((await new Browser().get('/login', { [CLOCK_HEADER]: seconds })).status, `[${seconds}]`).toBe(400)
    }
  })
})

describe('signed-in routes', () => {
  test('answer a guest with a 401 that names no page', async () => {
    const answer = await new Browser().get('/user/sessions')

    expect(answer.status).toBe(401)
    expect(answer.body).toEqual({ message: expect.any(String) })
  })
})
