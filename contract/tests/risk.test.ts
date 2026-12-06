import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { signedIn, signInWithPassword } from '../src/flows'
import { createUser, type LoggedEvent, mailTo, securityLog, type SentMail, type User } from '../src/hooks'

// Risk signals, with a locator that reads Cloudflare's location headers.
// The contract app runs each built-in signal only for a request whose
// X-Keyring-Test-Signals header names it, so no other test sees one fire.
// Keyring's own response answers: 30 or more asks for another factor, 60
// or more also emails the owner, and 90 or more refuses the sign in.

const SIGNALS = 'X-Keyring-Test-Signals'

// Cloudflare's location headers come through the contract app's trusted
// proxy, on 127.0.0.1, which says so with X-Forwarded-For: a locator only
// believes them from a trusted proxy.
const PROXY = { 'X-Forwarded-For': '127.0.0.1' }
const LONDON = { ...PROXY, 'CF-IPCountry': 'GB', 'CF-IPCity': 'London', 'CF-IPLatitude': '51.5072', 'CF-IPLongitude': '-0.1276' }
const NEW_YORK = { ...PROXY, 'CF-IPCountry': 'US', 'CF-IPCity': 'New York', 'CF-IPLatitude': '40.7128', 'CF-IPLongitude': '-74.0060' }

const SAFARI_ON_MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15'
const FIREFOX_ON_WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0'

/** The user's risk entries, oldest first. */
async function riskEntries(user: User): Promise<LoggedEvent[]> {
  return (await securityLog(user)).filter(event => event.type.startsWith('risk_'))
}

function signIn(browser: Browser, user: User, headers: Record<string, string> = {}) {
  return browser.post('/login', { email: user.email, password: user.password }, headers)
}

/** The email with this subject sent to an address, waiting for it. */
async function mailed(email: string, subject: string): Promise<SentMail> {
  for (let attempt = 0; attempt < 40; attempt++) {
    const found = (await mailTo(email)).find(sent => sent.subject === subject)

    if (found !== undefined) {
      return found
    }

    await Bun.sleep(50)
  }

  throw new Error(`No email "${subject}" arrived at ${email}.`)
}

/** The first link in an email whose path starts with `path` and holds `part`. */
function linkIn(mail: SentMail, path: string, part: string): string {
  const body = `${mail.text ?? ''}\n${mail.html ?? ''}`

  for (const match of body.matchAll(/https?:\/\/[^\s"'<>)\]]+/g)) {
    const url = new URL(match[0].replaceAll('&amp;', '&'))

    if (url.pathname.startsWith(path) && url.pathname.includes(part)) {
      return url.pathname
    }
  }

  throw new Error(`No ${path} link in "${mail.subject}".`)
}

/** Open an emailed email change link's page, and press its button. */
async function press(browser: Browser, link: string) {
  const page = await browser.get(link)

  expect(page.status).toBe(200)

  return await browser.post(page.body.props.url, { token: page.body.props.token })
}

describe('locations', () => {
  test('a device keeps where the locator places the sign in', async () => {
    const user = await createUser()
    const browser = new Browser()

    expect((await signIn(browser, user, LONDON)).status).toBe(200)

    const [device] = (await browser.get('/user/devices')).body.devices

    expect(device.location).toEqual({ country: 'GB', city: 'London', latitude: 51.5072, longitude: -0.1276 })
    expect(device.description).toBe('Unknown device near London')
  })

  test('a sign in the locator can\'t place keeps the last place it knew', async () => {
    const user = await createUser()
    const browser = new Browser()

    await signIn(browser, user, LONDON)
    expect((await browser.post('/logout')).status).toBe(204)
    await signIn(browser, user, { ...PROXY, 'CF-IPCountry': 'XX' })

    const [device] = (await browser.get('/user/devices')).body.devices

    expect(device.location.city).toBe('London')
  })
})

describe('risk at sign in', () => {
  test('a new device in a new country asks for more, and is logged', async () => {
    const user = await createUser()

    await signIn(new Browser(), user, LONDON)

    // 15 and 30: medium, which asks for a second factor the user doesn't
    // have, so they're signed in.
    const answer = await signIn(new Browser(), user, { ...NEW_YORK, [SIGNALS]: 'new_device,new_country' })

    expect(answer.status).toBe(200)

    const [entry, ...rest] = await riskEntries(user)

    expect(rest).toEqual([])
    expect(entry).toMatchObject({
      type: 'risk_step_up',
      severity: 'notice',
      meta: {
        checkpoint: 'login',
        score: 45,
        reasons: ['Signing in from a new device.', 'Signing in from a new country (US).'],
      },
    })
  })

  test('nothing is logged for a sign in no signal finds anything in', async () => {
    const user = await createUser()
    const browser = new Browser()

    await signIn(browser, user, LONDON)
    await browser.post('/logout')
    await signIn(browser, user, { ...LONDON, [SIGNALS]: 'new_device,new_country,impossible_travel' })

    expect(await riskEntries(user)).toEqual([])
  })

  test('travelling further than anyone could tells the owner', async () => {
    const user = await createUser()
    const browser = new Browser()

    await signIn(browser, user, LONDON)
    await browser.post('/logout')

    browser.travel(10 * 60)

    expect((await signIn(browser, user, { ...NEW_YORK, [SIGNALS]: 'impossible_travel' })).status).toBe(200)

    const [entry] = await riskEntries(user)

    expect(entry).toMatchObject({
      type: 'risk_step_up',
      meta: { checkpoint: 'login', score: 60, reasons: ['5570 km from the last sign in, 10 minutes later.'] },
    })

    const notice = (await mailTo(user.email, 2)).find(mail => mail.subject === 'Unusual activity on your account')

    expect(notice?.text).toContain('We noticed something unusual and asked for extra verification: 5570 km from the last sign in, 10 minutes later.')
  })

  test('a critical risk refuses the sign in as a wrong password, and signs nobody else out', async () => {
    const user = await createUser()
    const first = new Browser()

    await signIn(first, user, LONDON)

    const second = new Browser()
    const answer = await signIn(second, user, { ...NEW_YORK, [SIGNALS]: 'impossible_travel,new_country' })

    expect(answer.status).toBe(422)
    expect(answer.body.errors.email).toEqual(['These credentials do not match our records.'])
    expect(await signedIn(second)).toBe(false)
    expect(await signedIn(first)).toBe(true)

    const events = await securityLog(user)
    const [entry] = events.filter(event => event.type.startsWith('risk_'))

    expect(entry).toMatchObject({ type: 'risk_denied', severity: 'warning', meta: { checkpoint: 'login', score: 90 } })
    // Refused after the password was right: not a wrong password.
    expect(events.filter(event => event.type === 'factor_failed')).toEqual([])
    expect(events.filter(event => event.type === 'signed_in')).toHaveLength(1)
  })

  test('a right password after several wrong ones tells the owner', async () => {
    const user = await createUser()
    const browser = new Browser()

    for (let attempt = 0; attempt < 5; attempt++) {
      expect((await browser.post('/login', { email: user.email, password: 'not the password at all' })).status).toBe(422)
    }

    // Past the account's five a minute.
    browser.travel(61)

    expect((await signIn(browser, user, { [SIGNALS]: 'success_after_failures' })).status).toBe(200)

    const [entry] = await riskEntries(user)

    expect(entry).toMatchObject({
      type: 'risk_step_up',
      meta: { checkpoint: 'login', score: 30, reasons: ['Signed in after 5 failed attempts in the last 1h.'] },
    })
    expect((await mailTo(user.email, 2)).map(mail => mail.subject)).toContain('Unusual activity on your account')
  })

  test('the first sign in for a long while tells the owner', async () => {
    const user = await createUser()
    const browser = new Browser()

    await signIn(browser, user)
    await browser.post('/logout')

    browser.travel(91 * 24 * 60 * 60)
    // The session ran out long ago: a new one, with a new token.
    await browser.get('/login')

    expect((await signIn(browser, user, { [SIGNALS]: 'inactive_account' })).status).toBe(200)

    const [entry] = await riskEntries(user)

    expect(entry).toMatchObject({
      type: 'risk_step_up',
      meta: { checkpoint: 'login', score: 30, reasons: ['The first sign in for 91 days.'] },
    })
  })

  test('a new address in the last week asks for more', async () => {
    const user = await createUser()
    const here = new Browser()
    await signInWithPassword(here, user)
    const email = `changed-${crypto.randomUUID()}@example.test`

    // Both addresses confirm, which applies the change.
    expect((await here.post('/user/email', { email })).status).toBe(200)
    const fromNew = linkIn(await mailed(email, 'Confirm your new email address'), '/email-changes/', '/confirm/')
    const fromCurrent = linkIn(await mailed(user.email, 'Your email address is being changed'), '/email-changes/', '/confirm/')
    expect((await press(new Browser(), fromNew)).status).toBe(200)
    expect((await press(here, fromCurrent)).body.status).toBe('email-changed')

    // 15 and 25: medium, with only a password to give.
    const changed = { ...user, email }
    const answer = await signIn(new Browser(), changed, { [SIGNALS]: 'recently_changed_recovery,new_device' })

    expect(answer.status).toBe(200)

    const [entry] = await riskEntries(changed)

    expect(entry).toMatchObject({
      type: 'risk_step_up',
      meta: {
        checkpoint: 'login',
        score: 40,
        reasons: ['Signing in from a new device.', 'The email address changed recently.'],
      },
    })
  })

  test('a right password from an address where other accounts failed tells the owner', async () => {
    for (let account = 0; account < 5; account++) {
      const other = await createUser()

      expect((await new Browser().post('/login', { email: other.email, password: 'not the password at all' })).status).toBe(422)
    }

    const user = await createUser()

    expect((await signIn(new Browser(), user, { [SIGNALS]: 'credential_stuffing' })).status).toBe(200)

    const [entry] = await riskEntries(user)

    expect(entry).toMatchObject({ type: 'risk_step_up', meta: { checkpoint: 'login', score: 40 } })
    // At least the five: the rest of the suite fails from this address too.
    expect((entry!.meta!.reasons as string[])[0]).toMatch(/^Failed attempts on \d+ other accounts from this IP address in the last 1h\.$/)
  // Six accounts, each a password hash and a refusal's timebox: more than
  // bun's own five seconds where the server hashes as slowly as production.
  }, 30_000)
})

describe('risk on signed-in requests', () => {
  test('a session that turns up in another browser asks for a fresh verification', async () => {
    const user = await createUser()
    const browser = new Browser(undefined, SAFARI_ON_MAC)

    await signInWithPassword(browser, user)

    // The session's cookie, sent from another browser.
    const stolen = browser.copy(FIREFOX_ON_WINDOWS)
    const asked = { [SIGNALS]: 'session_fingerprint_changed' }

    expect((await stolen.get('/user/sessions', asked)).status).toBe(200)
    // Signing out the others wants a verification from the last 15 minutes,
    // which signing in a moment ago was, until the session forgot it.
    expect((await stolen.delete('/user/sessions', undefined, asked)).status).toBe(423)

    const entries = await riskEntries(user)

    // Once: the record now has the browser it moved to.
    expect(entries).toHaveLength(1)
    expect(entries[0]).toMatchObject({
      type: 'risk_step_up',
      meta: { checkpoint: 'request', score: 60, reasons: ['The session moved from Safari on macOS to Firefox on Windows.'] },
    })
    expect((await mailTo(user.email, 2)).map(mail => mail.subject)).toContain('Unusual activity on your account')
  })

  test('a session that keeps its browser carries on', async () => {
    const user = await createUser()
    const browser = new Browser(undefined, SAFARI_ON_MAC)

    await signInWithPassword(browser, user)

    expect((await browser.delete('/user/sessions', undefined, { [SIGNALS]: 'session_fingerprint_changed' })).status).toBe(200)
    expect(await riskEntries(user)).toEqual([])
  })
})
