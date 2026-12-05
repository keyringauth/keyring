import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, confirm, RFC_3339, signedIn, signInWithPassword } from '../src/flows'
import { addTotp, createUser, sessionRecords, type User } from '../src/hooks'

// The user's sessions: one per browser they signed in from. Ending them
// changes how someone is signed in, so it needs a verification from the
// last 15 minutes. Each browser here has its own user agent, as different
// devices would.

/** A user signed in from this many browsers. */
async function signedInFrom(count: number): Promise<{ user: User, browsers: Browser[] }> {
  const user = await createUser()
  const browsers = Array.from({ length: count }, (_, i) => new Browser(undefined, `KeyringContract/1.0 (Device ${i + 1})`))

  for (const browser of browsers) {
    await signInWithPassword(browser, user)
  }

  return { user, browsers }
}

/** A signed-out browser's answer, which tells it to sign in again. */
function expectSignedOutAnswer(answer: { status: number, body: any }) {
  expect(answer.status).toBe(401)
  expect(answer.body).toEqual({ status: 'signed-out', message: expect.any(String), page: 'login', redirect: expect.any(String) })
}

describe('listing sessions', () => {
  test('lists every session, with the one asking marked current', async () => {
    const { browsers: [first] } = await signedInFrom(3)

    const answer = await first.get('/user/sessions')

    expect(answer.status).toBe(200)
    expect(answer.body.sessions).toHaveLength(3)
    expect(answer.body.sessions.filter((session: any) => session.current)).toHaveLength(1)

    for (const session of answer.body.sessions) {
      expect(session).toEqual({
        id: expect.stringMatching(/^[0-9a-f]{64}$/),
        // A user agent naming no browser or platform it knows has no name.
        name: null,
        ip: '127.0.0.1',
        // The device the session signed in from, by its ULID.
        device: expect.stringMatching(/^[0-9a-z]{26}$/),
        remembered: false,
        signedInAt: expect.stringMatching(RFC_3339),
        lastActiveAt: expect.stringMatching(RFC_3339),
        expiresAt: expect.stringMatching(RFC_3339),
        current: expect.any(Boolean),
        impersonated: false,
        impersonator: null,
      })
    }
  })

  test('names a session by the browser and platform its user agent says', async () => {
    const user = await createUser()
    const browser = new Browser(undefined, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0')
    await signInWithPassword(browser, user)

    const [session] = (await browser.get('/user/sessions')).body.sessions

    expect(session.name).toBe('Firefox on Windows')
  })

  test('gives each session a handle that is none of its cookies', async () => {
    const { browsers: [first] } = await signedInFrom(1)

    const [session] = (await first.get('/user/sessions')).body.sessions

    for (const cookie of first.cookies.values()) {
      expect(decodeURIComponent(cookie.value)).not.toContain(session.id)
    }
  })

  test('each browser sees itself as the current one', async () => {
    const { browsers: [first, second] } = await signedInFrom(2)

    const mine = (await first.get('/user/sessions')).body.sessions.find((session: any) => session.current)
    const theirs = (await second.get('/user/sessions')).body.sessions.find((session: any) => session.current)

    expect(mine.id).not.toBe(theirs.id)
  })

  test('only lists the user\'s own sessions', async () => {
    await signedInFrom(2)
    const { browsers: [mine] } = await signedInFrom(1)

    expect((await mine.get('/user/sessions')).body.sessions).toHaveLength(1)
  })
})

describe('signing out one other session', () => {
  test('ends that session alone', async () => {
    const { browsers: [first, second, third] } = await signedInFrom(3)
    const theirs = (await second.get('/user/sessions')).body.sessions.find((session: any) => session.current)

    const answer = await first.delete(`/user/sessions/${theirs.id}`)

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'session-revoked', message: expect.any(String) })

    expectSignedOutAnswer(await second.get('/user/sessions'))
    expect(await signedIn(first)).toBe(true)
    expect(await signedIn(third)).toBe(true)

    const left = (await first.get('/user/sessions')).body.sessions.map((session: any) => session.id)

    expect(left).toHaveLength(2)
    expect(left).not.toContain(theirs.id)
  })

  test('someone else\'s session, or one that never existed, is a 404', async () => {
    const { browsers: [stranger] } = await signedInFrom(1)
    const { browsers: [mine] } = await signedInFrom(1)
    const theirs = (await stranger.get('/user/sessions')).body.sessions[0]

    expect((await mine.delete(`/user/sessions/${theirs.id}`)).status).toBe(404)
    expect((await mine.delete(`/user/sessions/${'0'.repeat(64)}`)).status).toBe(404)
    expect(await signedIn(stranger)).toBe(true)
  })

  test('a session that has ended is a 404', async () => {
    const { browsers: [first, second] } = await signedInFrom(2)
    const theirs = (await second.get('/user/sessions')).body.sessions.find((session: any) => session.current)

    expect((await first.delete(`/user/sessions/${theirs.id}`)).status).toBe(200)
    expect((await first.delete(`/user/sessions/${theirs.id}`)).status).toBe(404)
  })

  test('ending the current one is signing out', async () => {
    const { browsers: [first, second] } = await signedInFrom(2)
    const mine = (await first.get('/user/sessions')).body.sessions.find((session: any) => session.current)

    const answer = await first.delete(`/user/sessions/${mine.id}`)

    expect(answer.status).toBe(204)
    expect(await signedIn(first)).toBe(false)
    expect(await signedIn(second)).toBe(true)
  })
})

describe('signing out everywhere else', () => {
  test('ends every other session and keeps this one', async () => {
    const { browsers: [first, second, third] } = await signedInFrom(3)

    const answer = await first.delete('/user/sessions')

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'sessions-revoked', message: expect.any(String) })

    expectSignedOutAnswer(await second.get('/user/sessions'))
    expectSignedOutAnswer(await third.get('/user/sessions'))

    const left = (await first.get('/user/sessions')).body.sessions

    expect(left).toHaveLength(1)
    expect(left[0].current).toBe(true)
  })
})

describe('announcing the sessions that end', () => {
  test('notes each one announced, with why it ended, for the sweep', async () => {
    const { user, browsers: [first, , third] } = await signedInFrom(3)

    expect((await third.post('/logout')).status).toBe(204)
    expect((await first.delete('/user/sessions')).status).toBe(200)

    const records = await sessionRecords(user)
    const ended = records.filter(record => record.ended)
      .sort((a, b) => String(a.end_reason).localeCompare(String(b.end_reason)))

    // The one left is this browser's, which moved to a new record.
    expect(records.filter(record => !record.ended)).toEqual([
      { ended: false, end_reason: null, announced: false, announce_attempts: 0 },
    ])
    expect(ended).toEqual([
      { ended: true, end_reason: 'logged_out', announced: true, announce_attempts: 0 },
      { ended: true, end_reason: 'signed_out_everywhere', announced: true, announce_attempts: 0 },
    ])
  })
})

describe('a verification that has gone stale', () => {
  test('is a 423 naming the confirm page, and confirming with the password lets the request through', async () => {
    const { user, browsers: [first, second] } = await signedInFrom(2)
    first.travel(16 * 60)

    const refused = await first.delete('/user/sessions')

    expect(refused.status).toBe(423)
    expect(refused.body).toEqual({ message: expect.any(String), page: 'confirm', redirect: expect.any(String) })
    expect(await signedIn(second)).toBe(true)

    const page = await first.get('/confirm')

    expect(page.status).toBe(200)
    expect(page.body).toMatchObject({ page: 'confirm', props: { purpose: 'confirm', factor: 'password', alternatives: [] } })

    const wrong = await first.post('/confirm/password', { password: 'not the password' })

    expect(wrong.status).toBe(422)
    expect(wrong.body).toEqual({ message: expect.any(String), errors: { password: [expect.any(String)] }, reason: 'invalid_proof' })

    // Someone holding the cookies from before the confirm.
    const stale = first.copy('KeyringContract/1.0 (Copy)')
    const confirmed = await first.post('/confirm/password', { password: user.password })

    expect(confirmed.status).toBe(200)
    expect(confirmed.body).toEqual({ status: 'authenticated', redirect: expect.any(String) })
    // A confirm moves the browser to a new session, as signing in does.
    expect(await signedIn(stale)).toBe(false)

    expect((await first.delete('/user/sessions')).status).toBe(200)
    expect(await signedIn(second)).toBe(false)
  })

  test('holds back signing out one other session too', async () => {
    const { user, browsers: [first, second] } = await signedInFrom(2)
    const theirs = (await second.get('/user/sessions')).body.sessions.find((session: any) => session.current)
    first.travel(16 * 60)

    expect((await first.delete(`/user/sessions/${theirs.id}`)).status).toBe(423)
    expect((await confirm(first, { password: user.password })).status).toBe(200)
    expect((await first.delete(`/user/sessions/${theirs.id}`)).status).toBe(200)
  })

  test('takes every factor again from a user with two, one page at a time', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const first = new Browser()
    const second = new Browser(undefined, 'KeyringContract/1.0 (Device 2)')

    // The second browser signs in a 30 second step later, so its code isn't
    // the one the first already used.
    second.travel(30)

    for (const browser of [first, second]) {
      expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
      expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })).status).toBe(200)
    }

    first.travel(16 * 60)
    expect((await first.delete('/user/sessions')).status).toBe(423)

    const page = await first.get('/confirm')

    expect(page.body.props).toMatchObject({ purpose: 'confirm', factor: 'totp' })
    expect(page.body.props.alternatives).toContainEqual(expect.objectContaining({ factor: 'password' }))

    const halfway = await first.post('/confirm/totp', { code: await codeFor(first, secret) })

    expect(halfway.status).toBe(202)
    expect(halfway.body).toEqual({ status: 'challenge', page: 'confirm', redirect: expect.any(String) })
    expect((await first.delete('/user/sessions')).status).toBe(423)

    expect((await confirm(first, { password: user.password, totpSecret: secret })).status).toBe(200)
    expect((await first.delete('/user/sessions')).status).toBe(200)
    expect(await signedIn(second)).toBe(false)
  })
})
