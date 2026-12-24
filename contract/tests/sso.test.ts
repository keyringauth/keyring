import { describe, expect, test } from 'bun:test'
import { Browser, cookiesOnly } from '../src/browser'
import { baseUrl } from '../src/config'
import { codeFor, RFC_3339, signedIn, signInWithPassword } from '../src/flows'
import { addTotp, createUser, securityLog, type User } from '../src/hooks'
import { type Account, APPLE_PROVIDER, CLIENT_ID, POSTING_PROVIDER, PROVIDER, signIn } from '../src/idp'
import { VirtualPasskey } from '../src/passkey'

// Single sign-on with the fake OpenID Connect provider the suite serves
// (src/idp.ts), configured in each app as "contract". An account there signs
// nobody in until a user who's signed in links it, and a link then signs in
// like a password would: a user with a second factor is still asked for it.
// A link also confirms a step-up, by signing in at the provider again.

let accounts = 0

/** An account at the provider nobody has used yet. */
function account(extra: Partial<Account> = {}): Account {
  const subject = `contract-${Date.now()}-${++accounts}`

  return { subject, email: `${subject}@idp.test`, ...extra }
}

/** The path and query of a URL on the app, for the browser to request. */
function path(url: string): string {
  const parsed = new URL(url)

  return parsed.pathname + parsed.search
}

/** Send the browser to the provider to sign in, as the login page's button does. */
async function startSignIn(browser: Browser): Promise<string> {
  const answer = await browser.get(`/auth/${PROVIDER}/redirect`)

  expect(answer.status).toBe(200)

  return answer.body.url
}

/** Sign in at the provider as the account, and follow the callback back to the app. */
function back(browser: Browser, url: string, as: Account) {
  return browser.get(signIn(url, { ...as, clock: browser.clock }))
}

/** A whole sign in through the provider. */
async function signInThrough(browser: Browser, as: Account) {
  return back(browser, await startSignIn(browser), as)
}

/** Begin linking an account, as the sign-in methods page does. */
function beginLink(browser: Browser, user: User, password: string | null = user.password) {
  return browser.post('/user/authenticators/sso', { provider: PROVIDER, ...(password === null ? {} : { password }) })
}

/** Sign in with the password (and the app's code, for a user with one) in a browser of its own. */
async function signedInBrowser(user: User, totpSecret?: string): Promise<Browser> {
  const browser = new Browser()

  if (totpSecret === undefined) {
    await signInWithPassword(browser, user)

    return browser
  }

  expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
  expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, totpSecret) })).status).toBe(200)

  return browser
}

/** Link an account to the user, from a browser they're signed in on. */
async function link(user: User, as: Account, totpSecret?: string) {
  const browser = await signedInBrowser(user, totpSecret)
  const begun = await beginLink(browser, user)

  expect(begun.status).toBe(200)

  const linked = await back(browser, begun.body.enrollment.url, as)

  expect(linked.status).toBe(200)
  expect(linked.body.status).toBe('authenticator-added')

  return { browser, linked }
}

describe('signing in with an identity provider', () => {
  test('the login page offers each provider, with where its button goes', async () => {
    const page = await new Browser().get('/login')

    expect(page.status).toBe(200)
    expect(page.body.props.providers).toEqual([
      { name: PROVIDER, label: 'Contract', url: `${baseUrl()}/auth/${PROVIDER}/redirect` },
      { name: POSTING_PROVIDER, label: 'Contract (post)', url: `${baseUrl()}/auth/${POSTING_PROVIDER}/redirect` },
      { name: APPLE_PROVIDER, label: 'Apple', url: `${baseUrl()}/auth/${APPLE_PROVIDER}/redirect` },
    ])
  })

  test('the redirect sends the browser there with a state, a nonce and a PKCE challenge', async () => {
    const url = new URL(await startSignIn(new Browser()))
    const query = url.searchParams

    expect(query.get('response_type')).toBe('code')
    expect(query.get('client_id')).toBe(CLIENT_ID)
    expect(query.get('redirect_uri')).toBe(`${baseUrl()}/auth/${PROVIDER}/callback`)
    expect(query.get('scope')?.split(' ')).toContain('openid')
    expect(query.get('state')).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(query.get('nonce')).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(query.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(query.get('code_challenge_method')).toBe('S256')
    // Its sign ins count from when the user signed in there, so it's asked
    // to say.
    expect(JSON.parse(query.get('claims') ?? '{}')).toEqual({ id_token: { auth_time: { essential: true } } })
    expect(query.has('max_age')).toBe(false)
  })

  test('a provider that isn\'t configured isn\'t there', async () => {
    const browser = new Browser()

    expect((await browser.get('/auth/nobody/redirect')).status).toBe(404)
    expect((await browser.get('/auth/nobody/callback?state=x&code=y')).status).toBe(404)
  })

  test('a provider that sends the user back with a GET takes no POST at its callback', async () => {
    const browser = new Browser()

    expect((await browser.post(`/auth/${PROVIDER}/callback`, { state: 'x', code: 'y' })).status).toBe(404)
    // There's no POST route for a provider that isn't configured, only the GET.
    expect((await browser.post('/auth/nobody/callback', { state: 'x', code: 'y' })).status).toBe(405)
  })

  test('a linked account signs its user in', async () => {
    const user = await createUser()
    const at = account()
    await link(user, at)
    const browser = new Browser()

    const answer = await signInThrough(browser, at)

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'authenticated', redirect: expect.any(String), alerts: [] })
    expect(await signedIn(browser)).toBe(true)

    const signedInEvents = (await securityLog(user)).filter(event => event.type === 'signed_in')
    expect(signedInEvents[signedInEvents.length - 1]?.meta).toEqual({ factors: ['sso'] })
  })

  test('an account nobody linked signs nobody in, as a wrong password', async () => {
    const browser = new Browser()

    const answer = await signInThrough(browser, account())

    expect(answer.status).toBe(422)
    expect(answer.body).toEqual({ message: expect.any(String), errors: { email: [expect.any(String)] }, reason: 'invalid_credentials' })
    expect(await signedIn(browser)).toBe(false)
  })

  test('a user with a second factor is still asked for it', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const at = account()
    await link(user, at, secret)
    // A step on, so the app's next code isn't the one linking used.
    const browser = new Browser().travel(30)

    const answer = await signInThrough(browser, at)

    expect(answer.status).toBe(202)
    expect(answer.body).toEqual({ status: 'challenge', page: 'challenge', redirect: expect.any(String) })
    expect(await signedIn(browser)).toBe(false)

    const page = await browser.get('/login/challenge')
    expect(page.body.props.factor).toBe('totp')

    const done = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })
    expect(done.status).toBe(200)
    expect(done.body.status).toBe('authenticated')
    expect(await signedIn(browser)).toBe(true)
  })

  // Over a bearer token "remember me" sets no cookie (bearer-tokens.test.ts).
  test.if(cookiesOnly)('remember on the redirect remembers the sign in it finishes', async () => {
    const user = await createUser()
    const at = account()
    await link(user, at)
    const browser = new Browser()

    const answer = await browser.get(`/auth/${PROVIDER}/redirect?remember=1`)
    expect(answer.status).toBe(200)
    expect((await back(browser, answer.body.url, at)).status).toBe(200)

    expect(browser.cookies.has('remembered_session')).toBe(true)
    const listed = await browser.get('/user/sessions')
    expect(listed.body.sessions.find((session: any) => session.current).remembered).toBe(true)

    const forgetful = new Browser()
    expect((await signInThrough(forgetful, at)).status).toBe(200)
    expect(forgetful.cookies.has('remembered_session')).toBe(false)
  })

  test('saying no at the provider signs nobody in, and is no failure', async () => {
    const browser = new Browser()

    const answer = await back(browser, await startSignIn(browser), { ...account(), deny: true })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'sso-cancelled', message: expect.any(String), page: 'login', redirect: `${baseUrl()}/login` })
    expect(await signedIn(browser)).toBe(false)
  })
})

describe('the callback\'s state', () => {
  test('a callback another browser started is refused', async () => {
    const user = await createUser()
    const at = account()
    await link(user, at)
    const started = new Browser()
    const url = await startSignIn(started)

    const answer = await new Browser().get(signIn(url, at))

    expect(answer.status).toBe(422)
    expect(answer.body.errors).toEqual({ email: [expect.any(String)] })
  })

  test('a callback without a state is refused', async () => {
    const browser = new Browser()
    const url = new URL(signIn(await startSignIn(browser), account()), baseUrl())
    url.searchParams.delete('state')

    const answer = await browser.get(url.pathname + url.search)

    expect(answer.status).toBe(422)
    expect(answer.body.errors).toEqual({ email: [expect.any(String)] })
  })

  test('a state works once', async () => {
    const user = await createUser()
    const at = account()
    await link(user, at)
    const browser = new Browser()
    const callback = signIn(await startSignIn(browser), at)

    expect((await browser.get(callback)).status).toBe(200)

    // Signed in now: the spent state fails on the provider's field.
    const again = await browser.get(callback)
    expect(again.status).toBe(422)
    expect(again.body.errors).toEqual({ provider: [expect.any(String)] })

    // And signed out, from a copy of the browser from before.
    const copy = new Browser()
    const replayed = await copy.get(callback)
    expect(replayed.status).toBe(422)
    expect(await signedIn(copy)).toBe(false)
  })
})

describe('linking an account', () => {
  test('an account without a second factor links one with its password', async () => {
    const user = await createUser()
    const browser = await signedInBrowser(user)

    const without = await beginLink(browser, user, null)
    expect(without.status).toBe(422)
    expect(without.body.errors).toEqual({ password: [expect.any(String)] })

    const wrong = await beginLink(browser, user, 'not the password')
    expect(wrong.status).toBe(422)
    expect(wrong.body.errors).toEqual({ password: [expect.any(String)] })

    const begun = await beginLink(browser, user)
    expect(begun.status).toBe(200)
    expect(begun.body).toEqual({
      status: 'enrollment-started',
      message: expect.any(String),
      factor: 'sso',
      enrollment: { provider: PROVIDER, url: expect.any(String) },
    })
  })

  test('the provider\'s callback links the account it vouched for', async () => {
    const user = await createUser()
    const at = account()

    const { linked } = await link(user, at)

    expect(linked.body).toMatchObject({
      status: 'authenticator-added',
      message: expect.any(String),
      redirect: expect.any(String),
      authenticator: {
        factor: 'sso',
        id: expect.any(String),
        name: `Contract (${at.email})`,
        createdAt: expect.stringMatching(RFC_3339),
        lastUsedAt: null,
        provider: PROVIDER,
        email: at.email,
      },
    })

    expect((await securityLog(user)).map(event => event.type)).toContain('authenticator_added')
  })

  test('an account linked to someone else is refused, without saying whose', async () => {
    const at = account()
    await link(await createUser(), at)
    const other = await createUser()
    const browser = await signedInBrowser(other)
    const begun = await beginLink(browser, other)

    const answer = await back(browser, begun.body.enrollment.url, at)

    expect(answer.status).toBe(422)
    expect(answer.body.errors).toEqual({ provider: [expect.any(String)] })
    expect(await signedIn(new Browser())).toBe(false)
  })

  test('linking the same account again only brings it up to date', async () => {
    const user = await createUser()
    const at = account()
    const { browser } = await link(user, at)
    const begun = await beginLink(browser, user)

    const again = await back(browser, begun.body.enrollment.url, { ...at, email: `new-${at.email}` })

    expect(again.status).toBe(200)
    expect(again.body).toMatchObject({ status: 'authenticator-updated', authenticator: { factor: 'sso', email: `new-${at.email}` } })
  })

  test('a link that\'s refused at the provider links nothing', async () => {
    const user = await createUser()
    const browser = await signedInBrowser(user)
    const begun = await beginLink(browser, user)

    const answer = await back(browser, begun.body.enrollment.url, { ...account(), deny: true })

    expect(answer.status).toBe(200)
    expect(answer.body.status).toBe('sso-cancelled')
  })

  test('a new passkey excludes the user\'s keys, not their link', async () => {
    const user = await createUser()
    const { browser } = await link(user, account())
    const passkey = await VirtualPasskey.create()
    const first = await browser.post('/user/authenticators/passkey', { password: user.password })

    expect(first.status).toBe(200)
    expect(first.body.enrollment.options.excludeCredentials).toEqual([])
    expect((await browser.post('/user/authenticators/passkey/confirm', { credential: await passkey.attest(first.body.enrollment.options) })).status).toBe(200)

    const second = await browser.post('/user/authenticators/passkey', { password: user.password })

    expect(second.status).toBe(200)
    expect(second.body.enrollment.options.excludeCredentials.map((key: { id: string }) => key.id)).toEqual([passkey.id])
  })
})

describe('confirming it\'s you with a link', () => {
  /** A user signed in through their link, whose verification is no longer recent. */
  async function staleSession() {
    const user = await createUser()
    const at = account()
    await link(user, at)
    const browser = new Browser()
    expect((await signInThrough(browser, at)).status).toBe(200)
    browser.travel(16 * 60)

    const refused = await browser.delete('/user/sessions')
    expect(refused.status).toBe(423)

    return { user, at, browser }
  }

  /** The confirm page for the link, and where its button goes. */
  async function linkPage(browser: Browser) {
    const page = await browser.get('/confirm/sso')
    const props = structuredClone(page.body.props)

    expect(page.status).toBe(200)
    expect(page.body.props).toMatchObject({
      purpose: 'confirm',
      factor: 'sso',
      authenticator: { factor: 'sso', id: expect.any(String), provider: PROVIDER },
      challenge: { provider: PROVIDER, label: 'Contract', url: expect.any(String) },
    })

    return props
  }

  test('the confirm page offers the link, and signing in there again confirms', async () => {
    const { at, browser } = await staleSession()
    const props = await linkPage(browser)

    const away = await browser.get(path(props.challenge.url))
    expect(away.status).toBe(200)

    // A new sign in there and then, as the account it's linked to.
    const asked = new URL(away.body.url).searchParams
    expect(asked.get('max_age')).toBe('0')
    expect(asked.get('prompt')).toBe('login')
    expect(asked.get('login_hint')).toBe(at.email ?? null)

    const confirmed = await back(browser, away.body.url, at)

    expect(confirmed.status).toBe(200)
    expect(confirmed.body).toEqual({ status: 'authenticated', redirect: expect.any(String) })
    expect((await browser.delete('/user/sessions')).status).toBe(200)
  })

  test('a sign in there that isn\'t new doesn\'t confirm', async () => {
    const { at, browser } = await staleSession()
    const props = await linkPage(browser)
    const away = await browser.get(path(props.challenge.url))
    const now = Math.floor(Date.now() / 1000) + browser.clock

    const answer = await back(browser, away.body.url, { ...at, authTime: now - 60 * 60 })

    expect(answer.status).toBe(422)
    expect(answer.body.errors).toEqual({ email: [expect.any(String)] })
    expect((await browser.delete('/user/sessions')).status).toBe(423)
  })

  test('another account at the provider doesn\'t confirm', async () => {
    const { browser } = await staleSession()
    const props = await linkPage(browser)
    const away = await browser.get(path(props.challenge.url))

    const answer = await back(browser, away.body.url, account())

    expect(answer.status).toBe(422)
    expect(answer.body.errors).toEqual({ email: [expect.any(String)] })
    expect((await browser.delete('/user/sessions')).status).toBe(423)
  })
})
