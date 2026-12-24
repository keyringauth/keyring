import { describe, expect, test } from 'bun:test'
import { Browser, cookiesOnly } from '../src/browser'
import { codeFor, confirm, RFC_3339, sessionCookie, signedIn, signInWithPassword } from '../src/flows'
import { addTotp, createUser, linkIn, mailTo, securityLog, type User } from '../src/hooks'

// Devices, with Features::devices() on: the browsers a user has signed in
// from, by the device cookie. Signing one out ends its sessions. A user who
// proves two factors can ask for the device to be trusted. Each new device
// is emailed about, with a signed "this wasn't me" link whose page changes
// nothing and whose button signs the device out.

/** A user signed in from this many browsers, each a device of its own. */
async function signedInFrom(count: number): Promise<{ user: User, browsers: Browser[] }> {
  const user = await createUser()
  const browsers = Array.from({ length: count }, () => new Browser())

  for (const browser of browsers) {
    await signInWithPassword(browser, user)
  }

  return { user, browsers }
}

/** The devices as this browser's user sees them. */
async function devices(browser: Browser): Promise<any[]> {
  const answer = await browser.get('/user/devices')

  expect(answer.status).toBe(200)

  return answer.body.devices
}

/** Sign in with the password and the authenticator app, with `extra` sent with the code. */
async function signInWithCode(browser: Browser, user: User, secret: string, extra: Record<string, unknown> = {}) {
  expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)

  const answer = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret), ...extra })

  expect(answer.status).toBe(200)
}

function signedParts(link: string): { path: string, expires: string, signature: string } {
  const url = new URL(link, 'http://localhost')

  return { path: url.pathname, expires: url.searchParams.get('expires')!, signature: url.searchParams.get('signature')! }
}

describe('listing devices', () => {
  test('lists each device with its sessions, this one marked current', async () => {
    const { browsers: [first] } = await signedInFrom(2)

    const listed = await devices(first!)

    expect(listed).toHaveLength(2)
    expect(listed.filter(device => device.current)).toHaveLength(1)

    for (const device of listed) {
      expect(device).toEqual({
        id: expect.stringMatching(/^[0-9a-z]{26}$/),
        // A user agent naming no browser or platform it knows has no name.
        name: null,
        description: 'Unknown device',
        ip: '127.0.0.1',
        location: null,
        lastActiveAt: expect.stringMatching(RFC_3339),
        trusted: false,
        current: expect.any(Boolean),
        sessions: 1,
      })
    }
  })

  test('the sessions list names each session\'s device', async () => {
    const { browsers: [first] } = await signedInFrom(1)

    const [device] = await devices(first!)
    const [session] = (await first!.get('/user/sessions')).body.sessions

    expect(session.device).toBe(device.id)
  })

  test('a guest is told to sign in', async () => {
    expect((await new Browser().get('/user/devices')).status).toBe(401)
  })

  test('the app can name devices its own way', async () => {
    const user = await createUser()
    const app = new Browser(undefined, 'KeyringContractApp/2.0 (Browser)')
    const firefox = new Browser(undefined, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0')

    await signInWithPassword(app, user)
    await signInWithPassword(firefox, user)

    const listed = await devices(app)
    const named = (current: boolean) => listed.find(device => device.current === current)

    // The app's describer names its own user agent, and Keyring's reading
    // names the rest.
    expect(named(true)).toMatchObject({ name: 'Contract App', description: 'Contract App' })
    expect(named(false)).toMatchObject({ name: 'Firefox on Windows', description: 'Firefox on Windows' })

    const sessions = (await app.get('/user/sessions')).body.sessions
    expect(sessions.find((session: any) => session.current).name).toBe('Contract App')
  })
})

describe('signing devices out', () => {
  test('signing out another device ends its sessions', async () => {
    const { browsers: [mine, theirs] } = await signedInFrom(2)
    const other = (await devices(mine!)).find(device => !device.current)

    const answer = await mine!.delete(`/user/devices/${other.id}`)

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'device-revoked', message: expect.any(String) })
    expect(await signedIn(theirs!)).toBe(false)
    expect(await signedIn(mine!)).toBe(true)
    expect(await devices(mine!)).toHaveLength(1)
  })

  test('signing out this device signs this browser out', async () => {
    const { browsers: [browser] } = await signedInFrom(1)
    const [mine] = await devices(browser!)

    const answer = await browser!.delete(`/user/devices/${mine.id}`)

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'device-revoked', message: expect.any(String), page: 'login', redirect: expect.stringMatching(/\/login$/) })
    expect(await signedIn(browser!)).toBe(false)
  })

  // "Remember me" is cookies alone.
  test.if(cookiesOnly)('signing out the device this session was taken from signs this browser out', async () => {
    const user = await createUser()
    const owner = new Browser()
    expect((await owner.post('/login', { email: user.email, password: user.password, remember: true })).status).toBe(200)
    const [original] = await devices(owner)

    // A copy of the cookies, without the device cookie, comes back with no
    // session, so "remember me" moves the session to a device of its own.
    const copy = owner.copy('KeyringContract/1.0 (Somewhere else)')
    copy.cookies.delete(sessionCookie())
    copy.cookies.delete('known_device')
    expect(await signedIn(copy)).toBe(true)
    expect((await devices(copy)).find(device => device.current).id).not.toBe(original.id)

    let answer = await copy.delete(`/user/devices/${original.id}`)
    if (answer.status === 423) {
      expect((await confirm(copy, { password: user.password })).status).toBe(200)
      answer = await copy.delete(`/user/devices/${original.id}`)
    }

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'device-revoked', message: expect.any(String), page: 'login', redirect: expect.stringMatching(/\/login$/) })
    expect(await signedIn(copy)).toBe(false)
  })

  test('someone else\'s device, or one that doesn\'t exist, is a 404 on record', async () => {
    const { user, browsers: [mine] } = await signedInFrom(1)
    const { browsers: [theirs] } = await signedInFrom(1)
    const [their] = await devices(theirs!)

    expect((await mine!.delete(`/user/devices/${their.id}`)).status).toBe(404)
    expect((await mine!.delete('/user/devices/01aaaaaaaaaaaaaaaaaaaaaaaa')).status).toBe(404)

    expect(await signedIn(theirs!)).toBe(true)
    expect((await securityLog(user)).map(event => event.type)).toContain('access_refused')
  })

  test('signing out every other device keeps this one', async () => {
    const { browsers: [mine, theirs] } = await signedInFrom(2)

    const answer = await mine!.delete('/user/devices')

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'sessions-revoked', message: expect.any(String) })
    expect(await signedIn(mine!)).toBe(true)
    expect(await signedIn(theirs!)).toBe(false)
  })

  test('a device signed out goes on the security log', async () => {
    const { user, browsers: [mine] } = await signedInFrom(2)
    const other = (await devices(mine!)).find(device => !device.current)

    await mine!.delete(`/user/devices/${other.id}`)

    expect((await securityLog(user)).map(event => event.type)).toContain('device_revoked')
  })
})

describe('trusting a device', () => {
  test('the challenge offers it, and a right code with trust marks the device trusted', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const browser = new Browser()

    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    const page = await browser.get('/login/challenge')
    expect(page.body.props.canTrustDevice).toBe(true)
    const answer = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret), trust: true })
    expect(answer.status).toBe(200)

    const [device] = await devices(browser)
    expect(device.trusted).toBe(true)
  })

  test('trust asked for with the password counts once the code is right', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const browser = new Browser()

    expect((await browser.post('/login', { email: user.email, password: user.password, trust: true })).status).toBe(202)
    await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })

    const [device] = await devices(browser)
    expect(device.trusted).toBe(true)
  })

  test('without trust the device isn\'t trusted', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const browser = new Browser()

    await signInWithCode(browser, user, secret)

    const [device] = await devices(browser)
    expect(device.trusted).toBe(false)
  })

  test('a password alone never earns trust', async () => {
    const user = await createUser()
    const browser = new Browser()

    expect((await browser.post('/login', { email: user.email, password: user.password, trust: true })).status).toBe(200)

    const [device] = await devices(browser)
    expect(device.trusted).toBe(false)
  })

  test('signing out everywhere else stops trusting the other devices', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const trusted = new Browser()
    await signInWithCode(trusted, user, secret, { trust: true })
    // A step later, so its code isn't the one already used.
    const other = new Browser().travel(30)
    await signInWithCode(other, user, secret)

    expect((await other.delete('/user/sessions')).status).toBe(200)

    const listed = await devices(other)
    expect(listed.every(device => device.trusted === false)).toBe(true)
  })
})

describe('the "this wasn\'t me" link', () => {
  /** A user signed in from a new browser, and the link the email gave them. */
  async function reported(): Promise<{ user: User, browser: Browser, link: string }> {
    const { user, browsers: [browser] } = await signedInFrom(1)
    const mail = (await mailTo(user.email)).find(sent => linkIn(sent, '/devices/') !== null)
    const link = linkIn(mail!, '/devices/')!

    return { user, browser: browser!, link }
  }

  test('the new device email carries a signed link to the device', async () => {
    const { browser, link } = await reported()
    const [device] = await devices(browser)

    expect(link).toMatch(new RegExp(`^/devices/${device.id}/report\\?expires=\\d+&signature=[0-9a-f]{64}$`))
  })

  test('the link opens a page that changes nothing', async () => {
    const { browser, link } = await reported()
    const { path, expires, signature } = signedParts(link)

    const page = await new Browser().get(link)

    expect(page.status).toBe(200)
    expect(page.body).toEqual({ page: 'device-report', props: { device: 'Unknown device', url: path, expires, signature } })
    expect(await signedIn(browser)).toBe(true)
  })

  test('its button signs the device out, and sends whoever pressed it to log in', async () => {
    const { user, browser, link } = await reported()
    const { path, expires, signature } = signedParts(link)

    const answer = await new Browser().post(path, { expires, signature })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'device-reported', message: expect.any(String), page: 'login', redirect: expect.stringMatching(/\/login$/) })
    expect(await signedIn(browser)).toBe(false)
    expect((await securityLog(user)).map(event => event.type)).toContain('device_reported')
  })

  test('pressing it again changes nothing more', async () => {
    const { link } = await reported()
    const { path, expires, signature } = signedParts(link)

    await new Browser().post(path, { expires, signature })
    const again = await new Browser().post(path, { expires, signature })

    expect(again.status).toBe(200)
    expect(again.body.status).toBe('device-reported')
  })

  test('a link tampered with is refused', async () => {
    const { browser, link } = await reported()
    const { path, expires, signature } = signedParts(link)

    expect((await new Browser().get(link.replace('expires=', 'expires=1'))).status).toBe(403)
    expect((await new Browser().post(path, { expires: String(Number(expires) + 60), signature })).status).toBe(403)
    expect(await signedIn(browser)).toBe(true)
  })

  test('the signature in the URL rather than the body is refused', async () => {
    const { browser, link } = await reported()

    expect((await new Browser().post(link)).status).toBe(403)
    expect(await signedIn(browser)).toBe(true)
  })

  test('the link runs out after seven days', async () => {
    const { link } = await reported()

    expect((await new Browser().travel(8 * 24 * 60 * 60).get(link)).status).toBe(403)
  })
})
