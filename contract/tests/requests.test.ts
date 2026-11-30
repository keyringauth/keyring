import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { sessionCookie, signedIn } from '../src/flows'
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
        status: null,
        providers: expect.any(Array),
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

  test('a post without the xsrf token is refused with a 419, and signs nobody in', async () => {
    const user = await createUser()
    const browser = new Browser()

    await browser.get('/login')
    const answer = await browser.send('POST', '/login', { email: user.email, password: user.password })

    expect(answer.status).toBe(419)
    expect(answer.body).toEqual({ message: expect.any(String) })
    expect(await signedIn(browser)).toBe(false)
  })

  test('a post with a token that isn\'t the cookie\'s is refused too', async () => {
    const user = await createUser()
    const browser = new Browser()

    await browser.get('/login')
    const answer = await browser.post('/login', { email: user.email, password: user.password }, { 'X-XSRF-TOKEN': 'not-the-token' })

    expect(answer.status).toBe(419)
    expect(await signedIn(browser)).toBe(false)
  })
})

describe('signed-in routes', () => {
  test('answer a guest with a 401 that names no page', async () => {
    const answer = await new Browser().get('/user/sessions')

    expect(answer.status).toBe(401)
    expect(answer.body).toEqual({ message: expect.any(String) })
  })
})
