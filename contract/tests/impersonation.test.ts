import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, sessionCookie, signedIn, signInWithPassword } from '../src/flows'
import { addTotp, createUser, type LoggedEvent, securityLog, type User } from '../src/hooks'

// Impersonation: someone the app lets (here, anyone whose name starts with
// "Admin", impersonating anyone whose name doesn't) signs in as another
// user and comes back. Starting takes two factors proved in the last 15
// minutes. The impersonated session is a session of the user's own, listed
// to them, that proved nothing, and Keyring refuses every change to how
// the user signs in until it ends.

const REMEMBERED = 'remembered_session'

interface Admin {
  user: User
  secret: string
  browser: Browser
}

/** An admin with an authenticator app, signed in with both factors. */
async function signedInAdmin(options: { remember?: boolean, browser?: Browser } = {}): Promise<Admin> {
  const user = await createUser({ name: 'Admin Ada' })
  const { secret } = await addTotp(user)
  const browser = options.browser ?? new Browser()

  await signInWithCode(browser, user, secret, options.remember ?? false)

  return { user, secret, browser }
}

async function signInWithCode(browser: Browser, user: User, secret: string, remember = false) {
  expect((await browser.post('/login', { email: user.email, password: user.password, remember })).status).toBe(202)
  expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })).status).toBe(200)
}

async function impersonating(options: { remember?: boolean } = {}): Promise<{ admin: Admin, user: User }> {
  const admin = await signedInAdmin(options)
  const user = await createUser({ name: 'Taylor' })

  expect((await admin.browser.post(`/impersonate/${user.id}`)).status).toBe(200)

  return { admin, user }
}

async function sessions(browser: Browser): Promise<any[]> {
  const answer = await browser.get('/user/sessions')

  expect(answer.status).toBe(200)

  return answer.body.sessions
}

function entries(events: LoggedEvent[], type: string): LoggedEvent[] {
  return events.filter(event => event.type === type)
}

function expectSignedOut(answer: { status: number, body: any }) {
  expect(answer.status).toBe(401)
  expect(answer.body).toEqual({ status: 'signed-out', message: expect.any(String), page: 'login', redirect: expect.any(String) })
}

describe('starting', () => {
  test('signs in as the user, on a new session of theirs that names who is in it', async () => {
    const admin = await signedInAdmin()
    const user = await createUser({ name: 'Taylor' })
    const before = admin.browser.cookies.get(sessionCookie())?.value

    const answer = await admin.browser.post(`/impersonate/${user.id}`)

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'impersonation-started', message: expect.any(String), redirect: expect.any(String) })
    expect(answer.headers.get('clear-site-data')).toBe('"storage"')
    expect(admin.browser.cookies.get(sessionCookie())?.value).not.toBe(before)

    const [session] = await sessions(admin.browser)

    expect(session).toEqual({
      id: expect.stringMatching(/^[0-9a-f]{64}$/),
      name: null,
      ip: null,
      device: null,
      remembered: false,
      signedInAt: expect.any(String),
      lastActiveAt: expect.any(String),
      expiresAt: expect.any(String),
      current: true,
      impersonated: true,
      impersonator: { name: 'Admin Ada' },
    })
  })

  test('shows the user the session, beside their own', async () => {
    const { user } = await impersonating()
    const own = new Browser()
    await signInWithPassword(own, user)

    const listed = await sessions(own)

    expect(listed).toHaveLength(2)
    expect(listed.find((session: any) => session.impersonated)).toMatchObject({ current: false, impersonator: { name: 'Admin Ada' }, ip: null })
    expect(listed.find((session: any) => !session.impersonated)).toMatchObject({ current: true, ip: '127.0.0.1', impersonator: null })
  })

  test('is refused, the same way, for an ID nobody has, a user the app turns down and yourself', async () => {
    const admin = await signedInAdmin()
    const otherAdmin = await createUser({ name: 'Admin Bea' })
    const adminId = admin.user.id

    for (const id of ['999999999', String(otherAdmin.id), String(adminId), 'abc']) {
      const answer = await admin.browser.post(`/impersonate/${id}`)

      expect(answer.status).toBe(403)
      expect(answer.body).toEqual({ status: 'impersonation-refused', message: expect.any(String) })
    }

    // Still the admin.
    expect((await sessions(admin.browser))[0].impersonated).toBe(false)

    const refused = entries(await securityLog(admin.user), 'impersonation_refused')

    expect(refused.map(event => event.meta)).toEqual([
      { reason: 'not_found', user: '999999999' },
      { reason: 'not_allowed', user: String(otherAdmin.id) },
      { reason: 'self', user: String(adminId) },
      { reason: 'not_found', user: 'abc' },
    ])
    expect(refused[0]!.severity).toBe('warning')
  })

  test('is refused to someone the app doesn\'t let impersonate', async () => {
    const someone = await createUser({ name: 'Sam' })
    const { secret } = await addTotp(someone)
    const browser = new Browser()
    await signInWithCode(browser, someone, secret)
    const user = await createUser({ name: 'Taylor' })

    const answer = await browser.post(`/impersonate/${user.id}`)

    expect(answer.status).toBe(403)
    expect(answer.body.status).toBe('impersonation-refused')
  })

  test('needs a second factor, whatever the password proved', async () => {
    const admin = await createUser({ name: 'Admin Ada' })
    const browser = new Browser()
    await signInWithPassword(browser, admin)
    const user = await createUser({ name: 'Taylor' })

    const answer = await browser.post(`/impersonate/${user.id}`)

    expect(answer.status).toBe(403)
    expect(answer.body.status).toBe('enroll-first')
  })

  test('needs two factors proved in the last 15 minutes', async () => {
    const admin = await signedInAdmin()
    const user = await createUser({ name: 'Taylor' })

    admin.browser.travel(16 * 60)
    const answer = await admin.browser.post(`/impersonate/${user.id}`)

    expect(answer.status).toBe(423)
    expect(answer.body).toMatchObject({ page: 'confirm' })
  })

  test('is only a POST', async () => {
    const admin = await signedInAdmin()
    const user = await createUser({ name: 'Taylor' })

    expect([404, 405]).toContain((await admin.browser.get(`/impersonate/${user.id}`)).status)
  })

  test('is logged on both accounts, leaving the admin\'s address and browser off the user\'s', async () => {
    const { admin, user } = await impersonating()

    const [onAdmin] = entries(await securityLog(admin.user), 'impersonation_started')
    const [onUser] = entries(await securityLog(user), 'impersonation_started')
    const meta = { impersonator: String(admin.user.id), user: String(user.id) }

    expect(onAdmin).toMatchObject({ severity: 'notice', ip: '127.0.0.1', user_agent: admin.browser.userAgent, meta: { ...meta, role: 'impersonator' } })
    expect(onUser).toMatchObject({ severity: 'notice', ip: null, user_agent: null, meta: { ...meta, role: 'impersonated' } })
    // Nobody signed in: the user's sign-in entries aren't written.
    expect(entries(await securityLog(user), 'signed_in')).toEqual([])
  })
})

describe('while impersonating', () => {
  test('refuses every change to how the user signs in, and proving anything as them', async () => {
    const { admin, user } = await impersonating()
    const other = await createUser({ name: 'Other' })

    const refusals = [
      await admin.browser.put('/user/password', { current_password: user.password, password: 'a brand new password', password_confirmation: 'a brand new password' }),
      await admin.browser.delete('/user/sessions'),
      await admin.browser.post('/user/authenticators/totp'),
      await admin.browser.get('/confirm'),
      await admin.browser.post('/confirm/password', { password: user.password }),
      await admin.browser.post('/email/verification-notification'),
      await admin.browser.post(`/impersonate/${other.id}`),
    ]

    for (const answer of refusals) {
      expect(answer.status).toBe(403)
      expect(answer.body).toEqual({ status: 'impersonating', message: expect.any(String) })
    }
  })

  test('still lists the user\'s sessions and devices', async () => {
    const { admin } = await impersonating()

    expect((await admin.browser.get('/user/sessions')).status).toBe(200)
    expect((await admin.browser.get('/user/devices')).status).toBe(200)
  })
})

describe('stopping', () => {
  test('goes back to the admin\'s own session, on a new session ID', async () => {
    const { admin, user } = await impersonating()
    const before = admin.browser.cookies.get(sessionCookie())?.value

    const answer = await admin.browser.delete('/impersonate')

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'impersonation-ended', message: expect.any(String), redirect: expect.any(String) })
    expect(answer.headers.get('clear-site-data')).toBe('"storage"')
    expect(admin.browser.cookies.get(sessionCookie())?.value).not.toBe(before)

    const [session] = await sessions(admin.browser)
    expect(session).toMatchObject({ current: true, impersonated: false, ip: '127.0.0.1' })

    // The impersonated session has ended.
    const own = new Browser()
    await signInWithPassword(own, user)
    expect((await sessions(own)).filter((listed: any) => listed.impersonated)).toEqual([])
  })

  test('is a POST too, for a plain form', async () => {
    const { admin } = await impersonating()

    expect((await admin.browser.post('/impersonate')).body.status).toBe('impersonation-ended')
  })

  test('answers a second stop as back already', async () => {
    const { admin } = await impersonating()
    await admin.browser.delete('/impersonate')

    const again = await admin.browser.delete('/impersonate')

    expect(again.status).toBe(409)
    expect(again.body).toEqual({ status: 'not-impersonating', message: expect.any(String), redirect: expect.any(String) })
    expect(await signedIn(admin.browser)).toBe(true)
  })

  test('signs out when the admin\'s own session has ended meanwhile, clearing the cache too', async () => {
    const { admin } = await impersonating()
    // Elsewhere, half a minute on, so the code is a new one.
    const elsewhere = new Browser().travel(30)
    await signInWithCode(elsewhere, admin.user, admin.secret)
    expect((await elsewhere.delete('/user/sessions')).status).toBe(200)

    const answer = await admin.browser.delete('/impersonate')

    expectSignedOut(answer)
    expect(answer.headers.get('clear-site-data')).toBe('"cache", "storage"')
    expect(await signedIn(admin.browser)).toBe(false)
  })

  test('comes back with the second factor to prove again', async () => {
    const { admin } = await impersonating()
    await admin.browser.delete('/impersonate')
    const other = await createUser({ name: 'Taylor' })

    const answer = await admin.browser.post(`/impersonate/${other.id}`)

    expect(answer.status).toBe(423)
  })

  test('is logged on both accounts as stopped, going back', async () => {
    const { admin, user } = await impersonating()
    await admin.browser.delete('/impersonate')

    const [onAdmin] = entries(await securityLog(admin.user), 'impersonation_ended')
    const [onUser] = entries(await securityLog(user), 'impersonation_ended')
    const meta = { impersonator: String(admin.user.id), user: String(user.id), reason: 'stopped', returned: true }

    expect(onAdmin).toMatchObject({ severity: 'info', ip: '127.0.0.1', meta: { ...meta, role: 'impersonator' } })
    expect(onUser).toMatchObject({ ip: null, user_agent: null, meta: { ...meta, role: 'impersonated' } })
  })

  test('leaves the admin\'s "remember me" cookie alone, and moves it with their session', async () => {
    const admin = await signedInAdmin({ remember: true })
    const user = await createUser({ name: 'Taylor' })
    const cookie = admin.browser.cookies.get(REMEMBERED)?.value
    expect(cookie).toBeDefined()

    const started = await admin.browser.post(`/impersonate/${user.id}`)

    expect(started.set[REMEMBERED]).toBeUndefined()
    expect(admin.browser.cookies.get(REMEMBERED)?.value).toBe(cookie!)

    const stopped = await admin.browser.delete('/impersonate')

    expect(stopped.set[REMEMBERED]).toBeTruthy()
    expect(admin.browser.cookies.get(REMEMBERED)?.value).not.toBe(cookie!)
    expect((await sessions(admin.browser))[0]).toMatchObject({ current: true, remembered: true })
  })
})

describe('ending by itself', () => {
  test('goes back to the admin once impersonation.lifetime has passed', async () => {
    const { admin, user } = await impersonating()

    admin.browser.travel(61 * 60)
    const answer = await admin.browser.get('/user/sessions')

    expect(answer.status).toBe(409)
    expect(answer.body).toEqual({ status: 'impersonation-ended', message: expect.any(String), redirect: expect.any(String) })
    expect(answer.headers.get('clear-site-data')).toBe('"storage"')
    expect((await sessions(admin.browser))[0]).toMatchObject({ current: true, impersonated: false })
    expect(entries(await securityLog(user), 'impersonation_ended')[0]!.meta).toMatchObject({ reason: 'expired', returned: true })
  })

  test('goes back to the admin when the user ends the session from their own list', async () => {
    const { admin, user } = await impersonating()
    const own = new Browser()
    await signInWithPassword(own, user)
    const impersonated = (await sessions(own)).find((session: any) => session.impersonated)

    expect((await own.delete(`/user/sessions/${impersonated.id}`)).status).toBe(200)

    const answer = await admin.browser.get('/user/sessions')

    expect(answer.status).toBe(409)
    expect(answer.body.status).toBe('impersonation-ended')
    expect((await sessions(admin.browser))[0]).toMatchObject({ impersonated: false })
    expect(entries(await securityLog(user), 'impersonation_ended')[0]!.meta).toMatchObject({ reason: 'revoked', returned: true })
  })

  test('goes back to the admin when the user changes their password elsewhere', async () => {
    const { admin, user } = await impersonating()
    const own = new Browser()
    await signInWithPassword(own, user)
    const password = 'saffron kettle orbit meadow'

    expect((await own.put('/user/password', { current_password: user.password, password, password_confirmation: password })).status).toBe(200)

    const answer = await admin.browser.get('/user/sessions')

    expect(answer.status).toBe(409)
    expect(answer.body.status).toBe('impersonation-ended')
    expect((await sessions(admin.browser))[0]).toMatchObject({ current: true, impersonated: false })
    expect(entries(await securityLog(user), 'impersonation_ended')[0]!.meta).toMatchObject({ reason: 'revoked', returned: true })
  })

  test('signs out when the admin\'s own session has ended meanwhile', async () => {
    const { admin, user } = await impersonating()
    // Elsewhere, half a minute on, so the code is a new one.
    const elsewhere = new Browser().travel(30)
    await signInWithCode(elsewhere, admin.user, admin.secret)
    expect((await elsewhere.delete('/user/sessions')).status).toBe(200)

    const answer = await admin.browser.get('/user/sessions')

    expectSignedOut(answer)
    // Signed out, not moved to another session: the cache goes too.
    expect(answer.headers.get('clear-site-data')).toBe('"cache", "storage"')
    expect(await signedIn(admin.browser)).toBe(false)
    expect(entries(await securityLog(user), 'impersonation_ended')[0]!.meta).toMatchObject({ reason: 'impersonator_session_ended', returned: false })
  })
})

describe('signing out while impersonating', () => {
  test('signs the browser out of both sessions', async () => {
    const { admin, user } = await impersonating()

    expect((await admin.browser.post('/logout')).status).toBe(204)

    expect(await signedIn(admin.browser)).toBe(false)
    expect(entries(await securityLog(user), 'impersonation_ended')[0]!.meta).toMatchObject({ reason: 'signed_out', returned: false })
    expect(entries(await securityLog(admin.user), 'impersonation_ended')[0]!.meta).toMatchObject({ reason: 'signed_out', role: 'impersonator' })
    // Written about the user, so without the admin's address.
    expect(entries(await securityLog(user), 'signed_out')[0]).toMatchObject({ ip: null, user_agent: null })

    // The admin's own session ended with it: their remember-me-less browser
    // can't come back to it, and they have no session left.
    const elsewhere = new Browser().travel(30)
    await signInWithCode(elsewhere, admin.user, admin.secret)
    expect(await sessions(elsewhere)).toHaveLength(1)
  })
})
