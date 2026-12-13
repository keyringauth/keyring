import { describe, expect, test } from 'bun:test'
import { Browser, TOKEN_HEADER } from '../src/browser'
import { codeFor, confirm, expectCsrfRefused, sessionCookie, signedIn, signInWithPassword } from '../src/flows'
import { addTotp, createUser, securityLog } from '../src/hooks'

// Bearer session tokens, for a client that can't keep the session cookie:
// a frontend on another site, or a mobile app. A request with
// "Keyring-Session: bearer" gets a token in the Keyring-Session-Token
// header whenever its session has a new ID, and sends it back as
// "Authorization: Bearer". The token names the same session a cookie
// would, so everything that works on sessions works on it. These run over
// the bearer transport whatever KEYRING_CONTRACT_TRANSPORT says, and the
// session tests listed in contract/bin/bearer-files run over it too.

function bearer(userAgent?: string): Browser {
  return new Browser(undefined, userAgent, 'bearer')
}

function cookies(userAgent?: string): Browser {
  return new Browser(undefined, userAgent, 'cookie')
}

/** The answer a signed-out client gets, which tells it to sign in again. */
function expectSignedOut(answer: { status: number, body: any }) {
  expect(answer.status).toBe(401)
  expect(answer.body).toEqual({ status: 'signed-out', message: expect.any(String), page: 'login', redirect: expect.any(String) })
}

describe('issuing tokens', () => {
  test('gives a client that asks a token, and none of the session cookies', async () => {
    const client = bearer()

    const answer = await client.get('/login')

    expect(answer.status).toBe(200)
    expect(answer.headers.get(TOKEN_HEADER)).toEqual(expect.any(String))
    expect(answer.headers.get('Cache-Control')).toContain('no-store')
    expect(answer.set[sessionCookie()]).toBeUndefined()
    expect(answer.set['XSRF-TOKEN']).toBeUndefined()
  })

  test('gives no new token while the session keeps its ID', async () => {
    const client = bearer()
    await client.get('/login')

    const answer = await client.get('/login')

    expect(answer.status).toBe(200)
    expect(answer.headers.get(TOKEN_HEADER)).toBeNull()
  })

  test('gives a token once a sign in completes, which signs the client in', async () => {
    const user = await createUser()
    const client = bearer()
    await client.get('/login')
    const guest = client.token

    const answer = await signInWithPassword(client, user)

    expect(answer.headers.get(TOKEN_HEADER)).toEqual(expect.any(String))
    expect(client.token).not.toBe(guest)
    expect(await signedIn(client)).toBe(true)
    expect(Object.keys(answer.set)).not.toContain(sessionCookie())
  })

  test('signs in with a second factor, with no XSRF token', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const client = bearer()

    expect((await client.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await client.post('/login/challenge/totp', { code: await codeFor(client, secret) })).status).toBe(200)

    expect(await signedIn(client)).toBe(true)
  })

  test('sends no "remember me" cookies, even when asked to remember', async () => {
    const user = await createUser()
    const client = bearer()

    const answer = await client.post('/login', { email: user.email, password: user.password, remember: true })

    expect(answer.status).toBe(200)
    expect(Object.keys(answer.set).filter(name => name.includes('remember'))).toEqual([])
  })
})

describe('reading tokens', () => {
  test('never reads a token from the query string', async () => {
    const user = await createUser()
    const client = bearer()
    await signInWithPassword(client, user)
    const token = encodeURIComponent(client.token!)

    const stranger = bearer()
    const answer = await stranger.get(`/user/sessions?token=${token}&access_token=${token}`)

    expect(answer.status).toBe(401)
  })

  test('takes the scheme in any case', async () => {
    const user = await createUser()
    const client = bearer()
    await signInWithPassword(client, user)

    const answer = await client.get('/user/sessions', { Authorization: `bearer ${client.token}` })

    expect(answer.status).toBe(200)
  })

  test('reads a token sent without Keyring-Session, and sets no cookies', async () => {
    const user = await createUser()
    const client = bearer()
    await signInWithPassword(client, user)

    // A client that only sends the token, with nothing else of a bearer
    // client's.
    const answer = await cookies().get('/user/sessions', { Authorization: `Bearer ${client.token}` })

    expect(answer.status).toBe(200)
    expect(answer.set[sessionCookie()]).toBeUndefined()
    expect(answer.set['XSRF-TOKEN']).toBeUndefined()
  })

  test('starts a new session for a token that is not the app\'s', async () => {
    const client = bearer()
    client.token = 'not-a-token'

    const answer = await client.get('/login')

    expect(answer.status).toBe(200)
    expect(client.token).not.toBe('not-a-token')
    expect(await signedIn(client)).toBe(false)
  })

  test('uses the token, not a session cookie sent alongside', async () => {
    const owner = await createUser()
    const someoneElse = await createUser()
    const client = bearer()
    await signInWithPassword(client, owner)
    const browser = cookies()
    await signInWithPassword(browser, someoneElse)

    // The bearer client sends the other browser's session cookie too.
    for (const [name, cookie] of browser.cookies) {
      client.cookies.set(name, { ...cookie })
    }

    const answer = await client.get('/user/sessions')

    expect(answer.status).toBe(200)
    expect(answer.body.sessions).toHaveLength(1)

    // Asking for a token with only the cookie is a new session of its own.
    const asking = bearer()
    for (const [name, cookie] of browser.cookies) {
      asking.cookies.set(name, { ...cookie })
    }

    expect(await signedIn(asking)).toBe(false)
  })
})

// Authorization headers that hold no token of the app's: another package's,
// a gateway's, or a token of the app's tampered with.
function foreignTokens(real: string): Record<string, string> {
  const tampered = real.slice(0, 10) + (real[10] === 'A' ? 'B' : 'A') + real.slice(11)

  return {
    'garbage': 'not-a-token',
    'a Sanctum token': `1|${'a'.repeat(40)}`,
    'a JWT': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl',
    'a tampered token': tampered,
  }
}

describe('foreign Authorization headers', () => {
  test('leave a cookie request to its cookies, with no token given', async () => {
    const user = await createUser()
    const browser = cookies()
    await signInWithPassword(browser, user)
    const real = bearer()
    await real.get('/login')

    for (const [name, token] of Object.entries(foreignTokens(real.token!))) {
      const answer = await browser.get('/user/sessions', { Authorization: `Bearer ${token}` })

      expect([name, answer.status]).toEqual([name, 200])
      expect([name, answer.headers.get(TOKEN_HEADER)]).toEqual([name, null])
    }

    expect(await signedIn(browser)).toBe(true)
  })

  test('leave the CSRF check to the cookies', async () => {
    const user = await createUser()
    const browser = cookies()
    await signInWithPassword(browser, user)
    const authorization = { Authorization: `Bearer 1|${'a'.repeat(40)}` }

    // With no XSRF token, refused as any cookie request is.
    expectCsrfRefused(await browser.send('POST', '/logout', {}, authorization))
    expect(await signedIn(browser)).toBe(true)

    // With it, the cookie session signs out.
    expect((await browser.post('/logout', {}, authorization)).status).toBe(204)
    expect(await signedIn(browser)).toBe(false)
  })

  test('with Keyring-Session: bearer, start a new session of their own, never the cookie\'s', async () => {
    const user = await createUser()
    const browser = cookies()
    await signInWithPassword(browser, user)

    const answer = await browser.get('/user/sessions', { 'Authorization': `Bearer 1|${'a'.repeat(40)}`, 'Keyring-Session': 'bearer' })

    expect(answer.status).toBe(401)
    expect(answer.headers.get(TOKEN_HEADER)).toEqual(expect.any(String))
    expect(answer.set[sessionCookie()]).toBeUndefined()
    expect(await signedIn(browser)).toBe(true)
  })

  test('never stand in for a token of the app\'s whose session ended', async () => {
    const user = await createUser()
    const other = await createUser()
    const client = bearer()
    const elsewhere = cookies()
    await signInWithPassword(client, user)
    await signInWithPassword(elsewhere, user)
    expect((await elsewhere.delete('/user/sessions')).status).toBe(200)

    // The ended token with someone else's signed-in cookie, not asking for
    // a token: signed out, not the cookie's session.
    const browser = cookies()
    await signInWithPassword(browser, other)
    const answer = await browser.get('/user/sessions', { Authorization: `Bearer ${client.token}` })

    expectSignedOut(answer)
    expect(answer.headers.get(TOKEN_HEADER)).toEqual(expect.any(String))
    expect(answer.set[sessionCookie()]).toBeUndefined()
    expect(await signedIn(browser)).toBe(true)
  })
})

describe('remember me', () => {
  test('never signs a bearer request in with "remember me" cookies sent alongside', async () => {
    const user = await createUser()
    const browser = cookies()
    expect((await browser.post('/login', { email: user.email, password: user.password, remember: true })).status).toBe(200)
    const remembering = [...browser.cookies.keys()].filter(name => name !== sessionCookie() && name !== 'XSRF-TOKEN')

    expect(remembering.some(name => name.includes('remember'))).toBe(true)

    // A bearer client with no token yet, and the "remember me" cookies.
    const client = bearer()
    for (const name of remembering) {
      client.cookies.set(name, { ...browser.cookies.get(name)! })
    }

    const answer = await client.get('/user/sessions')

    expect(answer.status).toBe(401)
    expect(client.token).toEqual(expect.any(String))
    expect(Object.keys(answer.set).filter(name => name.includes('remember'))).toEqual([])
  })
})

describe('sessions', () => {
  test('lists a bearer session with the cookie ones, marked current to its client', async () => {
    const user = await createUser()
    const client = bearer()
    const browser = cookies()
    await signInWithPassword(client, user)
    await signInWithPassword(browser, user)

    const answer = await client.get('/user/sessions')

    expect(answer.status).toBe(200)
    expect(answer.body.sessions).toHaveLength(2)
    expect(answer.body.sessions.filter((session: any) => session.current)).toHaveLength(1)
  })

  test('ends the token when the client signs out, and gives a new guest one', async () => {
    const user = await createUser()
    const client = bearer()
    await signInWithPassword(client, user)
    const stolen = client.copy()

    const answer = await client.post('/logout')

    expect(answer.status).toBe(204)
    expect(client.token).not.toBe(stolen.token)
    expect(await signedIn(client)).toBe(false)
    expect((await stolen.get('/user/sessions')).status).toBe(401)
  })

  test('gives a new token on step-up, and signs out a copy of the old one', async () => {
    const user = await createUser()
    const client = bearer()
    await signInWithPassword(client, user)
    const before = client.copy()

    const answer = await confirm(client, { password: user.password })

    expect(answer.status).toBe(200)
    expect(answer.headers.get(TOKEN_HEADER)).toEqual(expect.any(String))
    expect(client.token).not.toBe(before.token)
    expect(await signedIn(client)).toBe(true)
    expect((await before.get('/user/sessions')).status).toBe(401)
  })

  test('gives a new token when the client signs out its other sessions', async () => {
    const user = await createUser()
    const client = bearer()
    const browser = cookies()
    await signInWithPassword(client, user)
    await signInWithPassword(browser, user)
    const before = client.token

    const answer = await client.delete('/user/sessions')

    expect(answer.status).toBe(200)
    expect(answer.headers.get(TOKEN_HEADER)).toEqual(expect.any(String))
    expect(client.token).not.toBe(before)
    expect(await signedIn(client)).toBe(true)
    expect(await signedIn(browser)).toBe(false)
  })

  test('ends the token when another session signs out everywhere else', async () => {
    const user = await createUser()
    const client = bearer()
    const browser = cookies()
    await signInWithPassword(client, user)
    await signInWithPassword(browser, user)

    expect((await browser.delete('/user/sessions')).status).toBe(200)
    const ended = client.token

    // The 401 hands the client a guest session's token in place of the
    // ended one.
    const answer = await client.get('/user/sessions')

    expectSignedOut(answer)
    expect(answer.headers.get(TOKEN_HEADER)).toEqual(expect.any(String))
    expect(client.token).not.toBe(ended)
    expect(await signedIn(client)).toBe(false)
  })

  test('ends the token when another session revokes it', async () => {
    const user = await createUser()
    const client = bearer()
    const browser = cookies()
    await signInWithPassword(client, user)
    await signInWithPassword(browser, user)
    const listed = (await browser.get('/user/sessions')).body.sessions
    const theirs = listed.find((session: any) => !session.current)

    expect((await browser.delete(`/user/sessions/${theirs.id}`)).status).toBe(200)

    expectSignedOut(await client.get('/user/sessions'))
  })

  test('gives a new token when the session rotates, and signs out a copy of the old one', async () => {
    const user = await createUser()
    const client = bearer()
    await signInWithPassword(client, user)
    const stolen = client.copy()
    const password = 'a different long passphrase'

    const answer = await client.put('/user/password', { current_password: user.password, password, password_confirmation: password })

    expect(answer.status).toBe(200)
    expect(answer.headers.get(TOKEN_HEADER)).toEqual(expect.any(String))
    expect(client.token).not.toBe(stolen.token)
    expect(await signedIn(client)).toBe(true)
    expect((await stolen.get('/user/sessions')).status).toBe(401)
  })
})

describe('impersonation', () => {
  test('is refused over bearer', async () => {
    const admin = await createUser({ name: 'Admin Ada' })
    const { secret } = await addTotp(admin)
    const user = await createUser({ name: 'Taylor' })
    const client = bearer()
    expect((await client.post('/login', { email: admin.email, password: admin.password })).status).toBe(202)
    expect((await client.post('/login/challenge/totp', { code: await codeFor(client, secret) })).status).toBe(200)

    const answer = await client.post(`/impersonate/${user.id}`)

    expect(answer.status).toBe(403)
    expect(answer.body).toMatchObject({ status: 'impersonation-refused' })
    expect((await securityLog(admin)).find(event => event.type === 'impersonation_refused')?.meta).toMatchObject({ reason: 'bearer' })
  })

  test('is refused over bearer before any step-up, which a cookie session is still asked for first', async () => {
    const admin = await createUser({ name: 'Admin Ada' })
    const cookieAdmin = await createUser({ name: 'Admin Bea' })
    const user = await createUser({ name: 'Taylor' })
    const client = bearer()
    const browser = cookies()
    for (const [each, who] of [[client, admin], [browser, cookieAdmin]] as const) {
      const { secret } = await addTotp(who)
      expect((await each.post('/login', { email: who.email, password: who.password })).status).toBe(202)
      expect((await each.post('/login/challenge/totp', { code: await codeFor(each, secret) })).status).toBe(200)
    }

    // Neither proved anything in the last 15 minutes.
    client.travel(16 * 60)
    browser.travel(16 * 60)
    const stepUp = await browser.post(`/impersonate/${user.id}`)
    const answer = await client.post(`/impersonate/${user.id}`)

    expect(stepUp.status).toBe(423)
    expect(stepUp.body).toMatchObject({ page: 'confirm' })
    expect(answer.status).toBe(403)
    expect(answer.body).toEqual({ status: 'impersonation-refused', message: expect.any(String) })
    expect((await securityLog(admin)).filter(event => event.type === 'impersonation_refused').map(event => event.meta?.reason)).toEqual(['bearer'])
  })

  test('is refused over bearer before a second factor is asked for', async () => {
    const admin = await createUser({ name: 'Admin Ada' })
    const user = await createUser({ name: 'Taylor' })
    const client = bearer()
    expect((await signInWithPassword(client, admin)).status).toBe(200)

    const answer = await client.post(`/impersonate/${user.id}`)

    expect(answer.status).toBe(403)
    expect(answer.body).toEqual({ status: 'impersonation-refused', message: expect.any(String) })
    expect((await securityLog(admin)).find(event => event.type === 'impersonation_refused')?.meta).toMatchObject({ reason: 'bearer' })
  })
})
