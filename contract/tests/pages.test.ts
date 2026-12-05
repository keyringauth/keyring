import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { baseUrl } from '../src/config'
import { codeFor, signedIn, signInWithPassword } from '../src/flows'
import { addTotp, createUser, latestLinkTo, type User } from '../src/hooks'

/**
 * A browser that doesn't ask for JSON: a page visit, a form posted without
 * JavaScript, or an Inertia visit. Keyring renders the page, redirects
 * with the status flashed, or redirects back with the errors, as Laravel
 * does for a page it serves. The suite reads the page an Inertia visit
 * gets, its page object, so both apps run Inertia's middleware with
 * nothing shared but the errors a form flashed.
 */
describe('pages and answers for a browser', () => {
  const url = (path: string) => baseUrl() + path

  /**
   * The page an Inertia visit gets: its component and props, with only
   * what Keyring and the errors put there. Laravel for Rust also shares the
   * page's head, which isn't Keyring's.
   */
  async function inertiaPage(browser: Browser, path: string): Promise<{ component: string, props: Record<string, any>, url: string }> {
    const answer = await browser.inertia('GET', path)

    expect(answer.status).toBe(200)
    expect(answer.headers.get('x-inertia')).toBe('true')

    const { head: _head, ...props } = answer.body.props

    return { component: answer.body.component, props, url: answer.body.url }
  }

  test('an Inertia visit gets a page as its component, auth/{page}, with the props a JSON client gets', async () => {
    const browser = new Browser()
    const json = await browser.get('/login')
    const page = await inertiaPage(browser, '/login')

    expect(page.component).toBe('auth/login')
    expect(page.url).toBe('/login')
    expect(page.props).toEqual({ errors: {}, ...json.body.props })
  })

  test('a form posted without JSON that fails goes back with its errors, and the page shows them', async () => {
    const user = await createUser()
    const browser = new Browser()

    const answer = await browser.visit('POST', '/login', { email: user.email, password: 'not the password' }, { Referer: url('/login') })

    expect(answer.status).toBe(302)
    expect(answer.headers.get('location')).toBe(url('/login'))

    // The next request gets what was flashed, so the page comes first.
    const page = await inertiaPage(browser, '/login')

    expect(page.props.errors).toEqual({ email: 'These credentials do not match our records.' })
    expect(await signedIn(browser)).toBe(false)
  })

  test('an Inertia form that fails goes back with its errors too', async () => {
    const user = await createUser()
    const browser = new Browser()

    const answer = await browser.inertia('POST', '/login', { email: user.email, password: 'not the password' }, { Referer: url('/login') })

    expect(answer.status).toBe(302)
    expect(answer.headers.get('location')).toBe(url('/login'))
    expect((await inertiaPage(browser, '/login')).props.errors).toEqual({ email: 'These credentials do not match our records.' })
  })

  test('a lockout goes back with its error, as any refused form does, whatever its status for JSON', async () => {
    const user = await createUser()
    const browser = new Browser()

    for (let attempt = 0; attempt < 5; attempt++) {
      await browser.visit('POST', '/login', { email: user.email, password: 'not the password' }, { Referer: url('/login') })
    }

    const answer = await browser.visit('POST', '/login', { email: user.email, password: user.password }, { Referer: url('/login') })

    expect(answer.status).toBe(302)
    expect(answer.headers.get('location')).toBe(url('/login'))
    expect((await inertiaPage(browser, '/login')).props.errors).toEqual({ email: expect.stringContaining('Too many') })
    expect(await signedIn(browser)).toBe(false)
  })

  test('an Inertia visit that asks for JSON is told a lockout as JSON, with its 429', async () => {
    const user = await createUser()
    const browser = new Browser()
    const json = { Accept: 'application/json', Referer: url('/login') }

    for (let attempt = 0; attempt < 5; attempt++) {
      expect((await browser.inertia('POST', '/login', { email: user.email, password: 'not the password' }, json)).status).toBe(422)
    }

    const answer = await browser.inertia('POST', '/login', { email: user.email, password: user.password }, json)

    expect(answer.status).toBe(429)
    expect(answer.body).toEqual({ message: expect.any(String), errors: { email: [expect.any(String)] }, reason: 'throttled' })
  })

  test('a status goes back with its message for the page to show', async () => {
    const user = await createUser()
    const browser = new Browser()

    const answer = await browser.visit('POST', '/forgot-password', { email: user.email }, { Referer: url('/forgot-password') })

    expect(answer.status).toBe(302)
    expect(answer.headers.get('location')).toBe(url('/forgot-password'))

    const page = await inertiaPage(browser, '/forgot-password')

    expect(page.component).toBe('auth/forgot-password')
    expect(page.props).toEqual({ errors: {}, status: 'If that address has an account, we\'ve emailed a link to reset the password.' })
  })

  test('a sign in goes on to where a JSON client is told to go', async () => {
    const user = await createUser()
    const home = (await signInWithPassword(new Browser(), user)).body.redirect
    const browser = new Browser()

    const answer = await browser.visit('POST', '/login', { email: user.email, password: user.password }, { Referer: url('/login') })

    expect(answer.status).toBe(302)
    expect(answer.headers.get('location')).toBe(home)
    expect(await signedIn(browser)).toBe(true)
  })

  test('a sign in that needs another factor goes on to the challenge page, which goes back to itself when a code is wrong', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const browser = new Browser()

    const answer = await browser.visit('POST', '/login', { email: user.email, password: user.password }, { Referer: url('/login') })

    expect(answer.status).toBe(302)
    expect(answer.headers.get('location')).toBe(url('/login/challenge'))

    const page = await inertiaPage(browser, '/login/challenge')

    expect(page.component).toBe('auth/challenge')
    expect(page.props).toMatchObject({ errors: {}, purpose: 'login', factor: 'totp' })

    // No Referer: the challenge page noted itself as the page to go back
    // to, which an Inertia visit otherwise isn't.
    const wrong = await browser.inertia('POST', '/login/challenge/totp', { code: '000000' })

    expect(wrong.status).toBe(302)
    expect(wrong.headers.get('location')).toBe(url('/login/challenge'))
    expect((await inertiaPage(browser, '/login/challenge')).props.errors).toEqual({ code: 'That didn\'t work. Check it and try again.' })

    const right = await browser.inertia('POST', '/login/challenge/totp', { code: await codeFor(browser, secret) })

    expect(right.status).toBe(302)
    expect(new URL(right.headers.get('location')!).origin).toBe(new URL(baseUrl()).origin)
    expect(await signedIn(browser)).toBe(true)
  })

  test('a change that needs a recent verification sends a browser to the confirm page, and back where it came from once confirmed', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)
    // Past the fifteen minutes a verification counts as recent for.
    browser.travel(16 * 60)

    const answer = await browser.visit('DELETE', '/user/sessions', {}, { Referer: url('/settings/security') })

    expect(answer.status).toBe(302)
    expect(answer.headers.get('location')).toBe(url('/confirm'))

    const page = await inertiaPage(browser, '/confirm')

    expect(page.component).toBe('auth/confirm')
    expect(page.props).toMatchObject({ purpose: 'confirm', factor: 'password' })

    const confirmed = await browser.inertia('POST', '/confirm/password', { password: user.password })

    expect(confirmed.status).toBe(302)
    expect(confirmed.headers.get('location')).toBe(url('/settings/security'))
  })

  test('signing out goes to the site\'s root, with nothing the session cached left in the browser', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const answer = await browser.visit('POST', '/logout', {})

    expect(answer.status).toBe(302)
    expect(answer.headers.get('location')!.replace(/\/$/, '')).toBe(baseUrl())
    expect(answer.headers.get('clear-site-data')).toBe('"cache", "storage"')
    expect(await signedIn(browser)).toBe(false)
  })

  /**
   * Sign the user's other browsers out from a new one, so the next request
   * of each finds its session ended.
   */
  async function signOutOthers(user: User): Promise<void> {
    const other = new Browser(undefined, 'KeyringContract/1.0 (Elsewhere)')
    await signInWithPassword(other, user)

    expect((await other.delete('/user/sessions')).status).toBe(200)
  }

  test('a page visit whose session ended is where the next sign in goes on to', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)
    await signOutOthers(user)

    const ended = await browser.visit('GET', '/user/sessions')

    expect(ended.status).toBe(302)
    expect(ended.headers.get('location')).toBe(url('/login'))

    const signedIn = await browser.post('/login', { email: user.email, password: user.password })

    expect(signedIn.body.redirect).toBe(url('/user/sessions'))
  })

  test('a JSON request whose session ended, from no page, has the next sign in go on to the site\'s root', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)
    await signOutOthers(user)

    expect((await browser.get('/user/sessions')).status).toBe(401)

    const signedIn = await browser.post('/login', { email: user.email, password: user.password })

    expect(signedIn.body.redirect).toBe(baseUrl())
  })

  test('a page on another site is never gone back to', async () => {
    const user = await createUser()
    const home = (await signInWithPassword(new Browser(), user)).body.redirect
    const browser = new Browser()
    await signInWithPassword(browser, user)
    await signOutOthers(user)

    expect((await browser.get('/user/sessions', { Referer: 'https://elsewhere.example/settings' })).status).toBe(401)

    const signedIn = await browser.post('/login', { email: user.email, password: user.password })

    expect(signedIn.body.redirect).toBe(home)
  })

  test('the pages emailed links open send no Referer, and Keyring\'s other pages only to the site', async () => {
    const browser = new Browser()

    for (const path of [
      '/reset-password/a-token?email=nobody%40example.test',
      '/email/verify/1/a-hash?expires=1&signature=a-signature',
      '/email-changes/a-change/confirm/a-token',
      '/email-changes/a-change/revert/a-token',
      '/devices/a-device/report?expires=1&signature=a-signature',
    ]) {
      expect((await browser.inertia('GET', path)).headers.get('referrer-policy')).toBe('no-referrer')
    }

    expect((await browser.get('/forgot-password')).headers.get('referrer-policy')).toBe('same-origin')
  })

  test('an Inertia form on an emailed link\'s page loads the next page in full once it\'s done', async () => {
    const user = await createUser()
    expect((await new Browser().post('/forgot-password', { email: user.email })).status).toBe(200)
    const path = (await latestLinkTo(user.email, '/reset-password/'))!
    const link = new URL(path, baseUrl())
    const browser = new Browser()
    const form = (password: string) => ({
      token: link.pathname.split('/').pop()!,
      email: link.searchParams.get('email')!,
      password,
      password_confirmation: password,
    })

    // Refused, it goes back to the page it's on, as an Inertia visit.
    const refused = await browser.inertia('POST', '/reset-password', form('short'), { Referer: link.toString() })

    expect(refused.status).toBe(302)
    expect(refused.headers.get('location')).toBe(link.toString())

    const done = await browser.inertia('POST', '/reset-password', form('saffron kettle orbit meadow'), { Referer: link.toString() })

    expect(done.status).toBe(409)
    expect(done.headers.get('x-inertia-location')).toBe(url('/login'))
  })
})
