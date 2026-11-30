import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, confirm, signedIn, signInWithPassword } from '../src/flows'
import { addRecoveryCodes, addTotp, createUser, type LoggedEvent, securityLog, type User } from '../src/hooks'
import { VirtualPasskey } from '../src/passkey'

// The security log: what happened to an account, as rows in
// keyring_events that either implementation writes and reads. The hook
// reads the user's rows as the table holds them.

/** A time as the table stores it: no offset, whole seconds. */
const STORED_TIME = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/

/** A request's ID: the same for every entry one request wrote. */
const REQUEST_ID = /^.{1,64}$/

function types(events: LoggedEvent[]): string[] {
  return events.map(event => event.type)
}

async function userWithTotp(): Promise<{ user: User, secret: string }> {
  const user = await createUser()
  const { secret } = await addTotp(user)

  return { user, secret }
}

/** The password, then a right code: signed in. */
async function signInWithCode(browser: Browser, user: User, secret: string) {
  expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)

  return await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })
}

describe('the security log', () => {
  test('a sign in from a new browser is logged with its device', async () => {
    const user = await createUser()
    const browser = new Browser()

    await signInWithPassword(browser, user)

    const events = await securityLog(user)
    const [device] = (await browser.get('/user/sessions')).body.sessions.map((session: any) => session.device)

    expect(types(events)).toEqual(['signed_in', 'new_device'])
    expect(events[0]).toEqual({
      type: 'signed_in',
      severity: 'info',
      factor: null,
      device_id: device,
      ip: '127.0.0.1',
      user_agent: browser.userAgent,
      request_id: expect.stringMatching(REQUEST_ID),
      meta: { factors: ['password'] },
      seen_at: null,
      created_at: expect.stringMatching(STORED_TIME),
    })
    expect(events[1]).toEqual({
      ...events[0],
      type: 'new_device',
      severity: 'notice',
      // The contract's user agents name no browser or platform.
      meta: { device: 'Unknown device' },
      created_at: expect.stringMatching(STORED_TIME),
    })
  })

  test('the same browser again is no new device, and signing out is logged', async () => {
    const user = await createUser()
    const browser = new Browser()

    await signInWithPassword(browser, user)
    expect((await browser.post('/logout')).status).toBe(204)
    await signInWithPassword(browser, user)

    expect(types(await securityLog(user))).toEqual(['signed_in', 'new_device', 'signed_out', 'signed_in'])
  })

  test('a wrong password is a failed factor on the account', async () => {
    const user = await createUser()

    expect((await new Browser().post('/login', { email: user.email, password: 'wrong' })).status).toBe(422)

    const events = await securityLog(user)

    expect(events).toHaveLength(1)
    expect(events[0]).toMatchObject({ type: 'factor_failed', severity: 'warning', factor: 'password', meta: null })
  })

  test('a wrong code after the password is a failed second factor, asked about at the next sign in', async () => {
    const { user, secret } = await userWithTotp()
    const owner = new Browser()
    const stranger = new Browser()

    // The owner's browser, which the account now knows.
    expect((await signInWithCode(owner, user, secret)).status).toBe(200)
    expect((await owner.post('/logout')).status).toBe(204)

    // Later, someone with the password and not the code.
    stranger.travel(2)
    expect((await stranger.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await stranger.post('/login/challenge/totp', { code: '000000' })).status).toBe(422)

    const failed = (await securityLog(user)).filter(event => event.type.endsWith('factor_failed'))

    expect(failed.map(event => [event.type, event.factor, event.severity])).toEqual([
      ['factor_failed', 'totp', 'warning'],
      ['second_factor_failed', 'totp', 'warning'],
    ])
    expect(failed[1].request_id).toBe(failed[0].request_id)

    // The owner's next sign in, with the next step's code, asks once.
    owner.travel(60)
    const answer = await signInWithCode(owner, user, secret)

    expect(answer.status).toBe(200)
    expect(answer.body.alerts).toEqual([
      { type: 'second_factor_failed', factor: 'totp', at: expect.stringMatching(/\+00:00$/), ip: '127.0.0.1' },
    ])

    const seen = (await securityLog(user)).find(event => event.type === 'second_factor_failed')

    expect(seen?.seen_at).toEqual(expect.stringMatching(STORED_TIME))

    // Asked once.
    expect((await owner.post('/logout')).status).toBe(204)
    owner.travel(120)
    expect((await signInWithCode(owner, user, secret)).body.alerts).toEqual([])
  })

  test('a recovery code used says how many are left', async () => {
    const { user } = await userWithTotp()
    const codes = await addRecoveryCodes(user)
    const browser = new Browser()

    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/recovery', { code: codes[0] })).status).toBe(200)

    const events = await securityLog(user)

    expect(types(events)).toEqual(['recovery_code_used', 'signed_in', 'new_device'])
    expect(events[0]).toMatchObject({ severity: 'notice', factor: 'recovery', meta: { remaining: 7 } })
    expect(events[1].meta).toEqual({ factors: ['password', 'recovery'] })
  })

  test('a passkey whose counter didn\'t go up is a suspected clone', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()
    const options = async () => (await browser.get('/login/passkey/options')).body.options

    expect((await browser.post('/login/passkey', { credential: await passkey.assert(await options()) })).status).toBe(200)
    expect((await browser.post('/logout')).status).toBe(204)

    passkey.counter = 0
    expect((await browser.post('/login/passkey', { credential: await passkey.assert(await options()) })).status).toBe(422)

    const events = await securityLog(user)

    expect(types(events)).toEqual(['signed_in', 'new_device', 'signed_out', 'clone_suspected', 'factor_failed'])
    expect(events[0].meta).toEqual({ factors: ['passkey'] })
    expect(events[3]).toMatchObject({ severity: 'critical', factor: 'passkey', meta: { name: expect.any(String) } })
    expect(events[4]).toMatchObject({ severity: 'warning', factor: 'passkey' })
  })

  test('ending a session, and asking to end one that isn\'t yours, are logged', async () => {
    const user = await createUser()
    const first = new Browser()
    const second = new Browser()
    await signInWithPassword(first, user)
    await signInWithPassword(second, user)

    const sessions = (await first.get('/user/sessions')).body.sessions
    const other = sessions.find((session: any) => !session.current).id
    const nobodys = '0'.repeat(64)

    expect((await first.delete(`/user/sessions/${nobodys}`)).status).toBe(404)
    expect((await first.delete(`/user/sessions/${other}`)).status).toBe(200)
    expect(await signedIn(second)).toBe(false)

    const events = (await securityLog(user)).filter(event => !['signed_in', 'new_device'].includes(event.type))

    expect(events.map(event => [event.type, event.severity, event.meta])).toEqual([
      ['access_refused', 'warning', { resource: 'session', id: nobodys }],
      ['sessions_revoked', 'info', { count: 1 }],
      ['session_ended', 'info', { reason: 'revoked' }],
    ])
  })

  test('signing out everywhere else, after a confirm, is logged with how many', async () => {
    const user = await createUser()
    const browsers = [new Browser(), new Browser(), new Browser()]

    for (const browser of browsers) {
      await signInWithPassword(browser, user)
    }

    const [first] = browsers
    first.travel(16 * 60)
    expect((await first.delete('/user/sessions')).status).toBe(423)
    expect((await confirm(first, { password: user.password })).status).toBe(200)
    expect((await first.delete('/user/sessions')).status).toBe(200)

    const events = (await securityLog(user)).filter(event => !['signed_in', 'new_device'].includes(event.type))

    expect(events.map(event => [event.type, event.meta])).toEqual([
      ['confirmed', { factors: ['password'] }],
      ['sessions_revoked', { count: 2 }],
    ])
  })
})
