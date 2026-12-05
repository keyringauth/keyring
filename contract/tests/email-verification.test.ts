import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { signInWithPassword } from '../src/flows'
import { createUser, linkIn, mailTo, securityLog } from '../src/hooks'

// Email verification. The emailed link is signed relative to the site, as
// Laravel signs it, so it opens on a frontend's host too. Opening it
// verifies nothing: its page posts the link's expiry and signature back.

const PASSWORD = 'violet hammock gravel tundra'

/** A user who registered, followed their link and signed in, and the link. */
async function verifiedThroughTheLink(): Promise<{ browser: Browser, email: string, link: string }> {
  const email = `verify-${crypto.randomUUID()}@example.test`
  await new Browser().post('/register', { name: 'Ada Example', email, password: PASSWORD, password_confirmation: PASSWORD })
  const link = linkIn((await mailTo(email))[0]!, '/email/verify/')!

  const browser = new Browser()
  await browser.get(link)
  expect((await browser.post('/login', { email, password: PASSWORD })).status).toBe(200)

  return { browser, email, link }
}

function signedParts(link: string): { path: string, expires: string, signature: string } {
  const url = new URL(link, 'http://localhost')

  return { path: url.pathname, expires: url.searchParams.get('expires')!, signature: url.searchParams.get('signature')! }
}

function expectVerified(answer: { status: number, body: any }, justNow: boolean) {
  expect(answer.status).toBe(200)
  expect(answer.body).toEqual({ status: 'email-verified', message: expect.any(String), justNow, redirect: expect.any(String) })
}

describe('email verification', () => {
  test('a verified user is told so by the notice page', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expectVerified(await browser.get('/email/verify'), false)
  })

  test('asking for another link when verified says so', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expectVerified(await browser.post('/email/verification-notification'), false)
  })

  test('asking again and again is limited to six a minute', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    for (let attempt = 0; attempt < 6; attempt++) {
      expect((await browser.post('/email/verification-notification')).status).toBe(200)
    }

    const limited = await browser.post('/email/verification-notification')
    expect(limited.status).toBe(429)
    expect(limited.body).toEqual({ message: expect.any(String), reason: 'throttled' })

    expect((await securityLog(user)).find(event => event.type === 'rate_limited')).toMatchObject({
      severity: 'warning',
      meta: { limiter: 'keyring', route: 'verification.send' },
    })
  })

  test('the link, opened by its verified owner, says the address is verified', async () => {
    const { browser, link } = await verifiedThroughTheLink()

    expectVerified(await browser.get(link), false)
  })

  test('its page\'s button, posting the link\'s signature, verifies', async () => {
    const { browser, link } = await verifiedThroughTheLink()
    const { path, expires, signature } = signedParts(link)

    expectVerified(await browser.post(path, { expires, signature }), true)
  })

  test('a signature that isn\'t the link\'s is refused, opened or posted', async () => {
    const { browser, link } = await verifiedThroughTheLink()
    const { path, expires } = signedParts(link)

    const opened = await browser.get(`${path}?expires=${expires}&signature=${'0'.repeat(64)}`)
    expect(opened.status).toBe(403)

    const posted = await browser.post(path, { expires, signature: '0'.repeat(64) })
    expect(posted.status).toBe(403)
  })

  test('a link opened after it ran out is refused', async () => {
    const { link } = await verifiedThroughTheLink()

    const answer = await new Browser().travel(61 * 60).get(link)

    expect(answer.status).toBe(403)
  })

  test('another user\'s link is refused', async () => {
    const { link } = await verifiedThroughTheLink()
    const someone = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, someone)

    const answer = await browser.get(link)

    expect(answer.status).toBe(403)
    expect((await securityLog(someone)).find(event => event.type === 'access_refused')).toMatchObject({
      meta: { resource: 'email_verification' },
    })
  })
})
