import { describe, expect, test } from 'bun:test'
import { Browser, type Cookie } from '../src/browser'
import { signedIn, signInWithPassword } from '../src/flows'
import { createUser, type User } from '../src/hooks'
import { type Account, POSTING_PROVIDER, signIn } from '../src/idp'

// A provider that posts the user back (response_mode=form_post), as Apple
// does: the fake provider again, as "contract-post". Its POST comes from
// another site, without the session cookie, so starting a sign in gives the
// browser a cookie of its own that ties the POST to it, and the POST sends
// the browser on to the callback with a one-time key.

const CALLBACK = `/auth/${POSTING_PROVIDER}/callback`

let accounts = 0

function account(): Account {
  const subject = `posted-${Date.now()}-${++accounts}`

  return { subject, email: `${subject}@idp.test` }
}

/** The binding cookie an answer gave the browser. */
function binding(answer: { set: Record<string, Cookie | null> }): Cookie {
  const cookie = Object.values(answer.set).find(cookie => cookie !== null && /^(__Secure-)?sso_binding_[0-9a-f]{16}$/.test(cookie.name))

  expect(cookie).toBeDefined()

  return cookie!
}

/** Send the browser to the provider: its URL, and the binding cookie. */
async function start(browser: Browser, path = `/auth/${POSTING_PROVIDER}/redirect`) {
  const answer = await browser.get(path)

  expect(answer.status).toBe(200)

  return { url: answer.body.url as string, cookie: binding(answer) }
}

/** What the provider posts back, as a path and its fields. */
function posted(url: string, as: Account): { path: string, fields: Record<string, string> } {
  const callback = new URL(signIn(url, as), 'http://app.test')

  return { path: callback.pathname, fields: Object.fromEntries(callback.searchParams) }
}

/** The provider's site posting to the app, from a browser holding only these cookies. */
function postBack(path: string, fields: Record<string, string>, cookies: Cookie[], clock = 0) {
  const poster = new Browser().travel(clock)

  for (const cookie of cookies) {
    poster.cookies.set(cookie.name, cookie)
  }

  return poster.postForm(path, fields)
}

/** The path and query of the 303's Location. */
function resumePath(answer: { status: number, headers: Headers }): string {
  expect(answer.status).toBe(303)

  const location = new URL(answer.headers.get('Location')!)

  return location.pathname + location.search
}

/** A user who linked the account, and a fresh browser. */
async function linkedUser(): Promise<{ user: User, at: Account }> {
  const user = await createUser()
  const at = account()
  const browser = new Browser()
  await signInWithPassword(browser, user)

  const begun = await browser.post('/user/authenticators/sso', { provider: POSTING_PROVIDER, password: user.password })
  expect(begun.status).toBe(200)

  const { path, fields } = posted(begun.body.enrollment.url, at)
  const linked = await browser.get(resumePath(await postBack(path, fields, [binding(begun)])))

  expect(linked.status).toBe(200)
  expect(linked.body.status).toBe('authenticator-added')

  return { user, at }
}

describe('a provider that posts the user back', () => {
  test('starting a sign in asks for a form post, and gives the browser a cookie kept to the callback', async () => {
    const browser = new Browser()
    const { url, cookie } = await start(browser)

    expect(new URL(url).searchParams.get('response_mode')).toBe('form_post')
    expect(cookie).toMatchObject({ httpOnly: true, secure: true, sameSite: 'none', path: CALLBACK, domain: null })
    expect(cookie.value.length).toBeGreaterThan(0)
  })

  test('the post sends the browser on with a one-time key and sets no cookie, and the key signs the user in', async () => {
    const { at } = await linkedUser()
    const browser = new Browser()
    const { url, cookie } = await start(browser)
    const { path, fields } = posted(url, at)

    const post = await postBack(path, fields, [cookie])
    const resume = resumePath(post)

    expect(resume).toMatch(new RegExp(`^${CALLBACK}\\?resume=[A-Za-z0-9_-]{43}$`))
    expect(post.set).toEqual({})

    const back = await browser.get(resume)

    expect(back.status).toBe(200)
    expect(back.body.status).toBe('authenticated')
    expect(back.set[cookie.name]).toBeNull()
    expect(await signedIn(browser)).toBe(true)
  })

  test('a post without the browser\'s cookie, or with another browser\'s, signs nobody in', async () => {
    const { at } = await linkedUser()
    const browser = new Browser()
    const { url } = await start(browser)
    const { cookie: theirs } = await start(new Browser())
    const { path, fields } = posted(url, at)

    for (const cookies of [[], [theirs]]) {
      const post = await postBack(path, fields, cookies)

      expect(resumePath(post)).toBe(CALLBACK)
    }

    expect((await browser.get(CALLBACK)).status).toBe(422)
  })

  test('a key works once, and only for the browser that started the sign in', async () => {
    const { at } = await linkedUser()
    const browser = new Browser()
    const { url, cookie } = await start(browser)
    const { path, fields } = posted(url, at)
    const resume = resumePath(await postBack(path, fields, [cookie]))

    // Another browser, with the cookie copied, but not the session.
    const stranger = new Browser()
    stranger.cookies.set(cookie.name, cookie)
    expect((await stranger.get(resume)).status).toBe(422)

    // The state's post is held once.
    expect(resumePath(await postBack(path, fields, [cookie]))).toBe(CALLBACK)
  })

  test('a code and state sent straight to the callback are refused', async () => {
    const { at } = await linkedUser()
    const browser = new Browser()
    const { url } = await start(browser)

    expect((await browser.get(signIn(url, at))).status).toBe(422)
  })

  test('the same url finishes a link after the user confirms it\'s them', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    // Nearly 15 minutes on, linking begins, and is no longer fresh by the
    // time the provider posts back.
    browser.travel(14 * 60)
    const begun = await browser.post('/user/authenticators/sso', { provider: POSTING_PROVIDER, password: user.password })
    expect(begun.status).toBe(200)
    browser.travel(2 * 60)

    const { path, fields } = posted(begun.body.enrollment.url, { ...account(), clock: browser.clock })
    const resume = resumePath(await postBack(path, fields, [binding(begun)], browser.clock))

    expect((await browser.get(resume)).status).toBe(423)
    expect((await browser.post('/confirm/password', { password: user.password })).status).toBe(200)

    const linked = await browser.get(resume)
    expect(linked.status).toBe(200)
    expect(linked.body.status).toBe('authenticator-added')
  })
})
