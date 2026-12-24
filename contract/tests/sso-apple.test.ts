import { describe, expect, test } from 'bun:test'
import { Browser, type Cookie } from '../src/browser'
import { signedIn, signInWithPassword } from '../src/flows'
import { createUser } from '../src/hooks'
import { apple, APPLE_APP_ID, APPLE_PROVIDER, type AppleAccount, appleNotification, signInWithApple } from '../src/idp'

// Sign in with Apple, with each app's own "apple" driver pointed at the
// suite's stand-in for Apple (src/idp.ts) as "contract-apple": no PKCE, a
// client secret the app signs with its key for every request, Apple's
// scopes and form post, and the server-to-server notifications Apple
// sends to POST /auth/{provider}/notifications.

const CALLBACK = `/auth/${APPLE_PROVIDER}/callback`
const NOTIFICATIONS = `/auth/${APPLE_PROVIDER}/notifications`

let accounts = 0

function account(extra: Partial<AppleAccount> = {}): AppleAccount {
  const subject = `000${Date.now()}.${++accounts}.apple`

  return { subject, email: `${subject}@privaterelay.appleid.com`, ...extra }
}

/** The binding cookie an answer gave the browser. */
function binding(answer: { set: Record<string, Cookie | null> }): Cookie {
  const cookie = Object.values(answer.set).find(cookie => cookie !== null && /^(__Secure-)?sso_binding_[0-9a-f]{16}$/.test(cookie.name))

  expect(cookie).toBeDefined()

  return cookie!
}

/** Apple's site posting to the app, from a browser holding only this cookie. */
function postBack(path: string, fields: Record<string, string>, cookie: Cookie, clock = 0) {
  const poster = new Browser().travel(clock)
  poster.cookies.set(cookie.name, cookie)

  return poster.postForm(path, fields)
}

/** The path and query of the 303's Location. */
function resumePath(answer: { status: number, headers: Headers }): string {
  expect(answer.status).toBe(303)

  const location = new URL(answer.headers.get('Location')!)

  return location.pathname + location.search
}

/** Link an Apple account to a new user, from a browser they're signed in on. */
async function linkedUser(at: AppleAccount = account()) {
  const user = await createUser()
  const browser = new Browser()
  await signInWithPassword(browser, user)

  const begun = await browser.post('/user/authenticators/sso', { provider: APPLE_PROVIDER, password: user.password })
  expect(begun.status).toBe(200)

  const { path, fields } = signInWithApple(begun.body.enrollment.url, at)
  const linked = await browser.get(resumePath(await postBack(path, fields, binding(begun))))

  expect(linked.status).toBe(200)
  expect(linked.body.status).toBe('authenticator-added')

  return { user, at, browser, linked }
}

/** Sign in with Apple in a new browser: the browser, and the callback's answer. */
async function tryApple(at: AppleAccount) {
  const browser = new Browser().travel(at.clock ?? 0)
  const started = await browser.get(`/auth/${APPLE_PROVIDER}/redirect`)
  const { path, fields } = signInWithApple(started.body.url, at)
  const back = await browser.get(resumePath(await postBack(path, fields, binding(started), browser.clock)))

  return { browser, back }
}

/** Sign in with Apple in a new browser. */
async function signInAtApple(at: AppleAccount): Promise<Browser> {
  const { browser, back } = await tryApple(at)

  expect(back.status).toBe(200)
  expect(back.body.status).toBe('authenticated')

  return browser
}

/** Apple posting a notification to the app, server to server. */
function notify(body: unknown, clock = 0) {
  return new Browser().travel(clock).send('POST', NOTIFICATIONS, body)
}

describe('signing in with apple', () => {
  test('starting a sign in asks for apple\'s scopes and a form post, with a nonce and no pkce', async () => {
    const answer = await new Browser().get(`/auth/${APPLE_PROVIDER}/redirect`)
    const query = new URL(answer.body.url).searchParams

    expect(answer.status).toBe(200)
    expect(query.get('response_mode')).toBe('form_post')
    expect(query.get('scope')).toBe('name email')
    expect(query.get('nonce')).toBeTruthy()
    expect(query.has('code_challenge')).toBe(false)
    expect(query.has('login_hint')).toBe(false)
  })

  test('a linked account signs in through the post and back, with a secret signed for each code', async () => {
    const { at } = await linkedUser()
    const signedAt = apple.refreshTokens.length

    const browser = await signInAtApple(at)

    expect(await signedIn(browser)).toBe(true)
    expect(apple.refreshTokens.length).toBe(signedAt + 1)
  })

  test('a first sign in, which posts the user\'s name beside the code, links as any other', async () => {
    const { linked, at } = await linkedUser(account({ user: { name: { firstName: 'Ada', lastName: 'Lovelace' } } }))

    expect(linked.body.authenticator).toMatchObject({ factor: 'sso', provider: APPLE_PROVIDER, email: at.email })
  })

  test('an account without an address links, and signs in, by its subject alone', async () => {
    const { linked, at } = await linkedUser(account({ email: undefined }))

    expect(linked.body.authenticator).toMatchObject({ factor: 'sso', provider: APPLE_PROVIDER, email: null })
    expect(await signedIn(await signInAtApple(at))).toBe(true)
  })

  test('a key held past a minute is refused', async () => {
    const { at } = await linkedUser()
    const browser = new Browser()
    const started = await browser.get(`/auth/${APPLE_PROVIDER}/redirect`)
    const { path, fields } = signInWithApple(started.body.url, at)
    const resume = resumePath(await postBack(path, fields, binding(started)))

    browser.travel(61)

    expect((await browser.get(resume)).status).toBe(422)
    expect(await signedIn(browser)).toBe(false)
  })
})

describe('apple\'s notifications', () => {
  test('consent-revoked signs the user out, keeps the link, and is answered with {}', async () => {
    const { at, browser } = await linkedUser()

    const answer = await notify(await appleNotification('consent-revoked', { subject: at.subject }))

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({})
    expect(answer.set).toEqual({})
    expect(await signedIn(browser)).toBe(false)
    expect(await signedIn(await signInAtApple(at))).toBe(true)
  })

  test('account-delete unlinks the account and signs the user out', async () => {
    const { at, browser } = await linkedUser()

    const answer = await notify(await appleNotification('account-delete', { subject: at.subject }))

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({})
    expect(await signedIn(browser)).toBe(false)
    expect((await tryApple(at)).back.status).toBe(422)
  })

  test('a copy apple sends again acts on nothing', async () => {
    const { at } = await linkedUser()
    const body = await appleNotification('consent-revoked', { subject: at.subject })
    expect((await notify(body)).status).toBe(200)

    const browser = await signInAtApple(at)
    const again = await notify(body)

    expect(again.status).toBe(200)
    expect(again.body).toEqual({})
    expect(await signedIn(browser)).toBe(true)
  })

  test('one about a link made since leaves it alone', async () => {
    const { at, browser } = await linkedUser()

    for (const eventTime of [0, Date.now() - 3_600_000]) {
      const answer = await notify(await appleNotification('consent-revoked', { subject: at.subject, eventTime }))

      expect(answer.status).toBe(200)
      expect(await signedIn(browser)).toBe(true)
    }
  })

  for (const type of ['consent-revoked', 'account-delete']) {
    test(`a late ${type} ends older sessions and keeps the newer Apple sign-in and link`, async () => {
      const { at, browser: before } = await linkedUser()
      const notification = await appleNotification(type, { subject: at.subject, clock: 120 })
      const later = { ...at, clock: 240 }
      const since = await signInAtApple(later)

      expect(await signedIn(before.travel(240))).toBe(true)
      const answer = await notify(notification, 240)

      expect(answer.status).toBe(200)
      expect(answer.body).toEqual({})
      expect(answer.set).toEqual({})
      expect(await signedIn(before)).toBe(false)
      expect(await signedIn(since)).toBe(true)
      expect(await signedIn(await signInAtApple(later))).toBe(true)
    })
  }

  test('one for the primary app id is taken, and one for another app refused', async () => {
    const { at, browser } = await linkedUser()

    const other = await notify(await appleNotification('consent-revoked', { subject: at.subject, audience: 'com.example.other' }))
    expect(other.status).toBe(400)
    expect(await signedIn(browser)).toBe(true)

    const primary = await notify(await appleNotification('consent-revoked', { subject: at.subject, audience: APPLE_APP_ID }))
    expect(primary.status).toBe(200)
    expect(await signedIn(browser)).toBe(false)
  })

  test('one apple\'s keys didn\'t sign, or that isn\'t a notification, is refused', async () => {
    const { at, browser } = await linkedUser()

    for (const body of [await appleNotification('consent-revoked', { subject: at.subject, forged: true }), { payload: 'nope' }, {}]) {
      const answer = await notify(body)

      expect(answer.status).toBe(400)
      expect(answer.set).toEqual({})
    }

    expect(await signedIn(browser)).toBe(true)
  })

  test('one that can\'t be checked, as apple\'s keys can\'t be read, is answered 503, so apple sends it again', async () => {
    const { at, browser } = await linkedUser()
    const body = await appleNotification('consent-revoked', { subject: at.subject, kid: 'contract-2' })

    apple.keysDown = true
    try {
      expect((await notify(body)).status).toBe(503)
      // Within the minute the keys aren't read again for a key they lack
      // (as on a second run of the suite), so it still can't be checked.
      expect((await notify(body)).status).toBe(503)
    } finally {
      apple.keysDown = false
    }

    expect(await signedIn(browser)).toBe(true)
  })
})
