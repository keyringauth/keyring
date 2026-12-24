import { describe, expect, test } from 'bun:test'
import { Browser, cookiesOnly } from '../src/browser'
import { codeFor, signedIn, signInWithPassword } from '../src/flows'
import { addTotp, createUser, type LoggedEvent, securityLog, sessionRecords } from '../src/hooks'

// Signing out from a route of the app's own, POST /contract/logout, which
// calls the framework's own sign-out past Keyring (Auth::logout(),
// auth.logout()). Keyring ends the session's record as it would its own
// sign-out's, so the session isn't left listed, and good, until it times
// out.

async function sessions(browser: Browser): Promise<any[]> {
  const answer = await browser.get('/user/sessions')

  expect(answer.status).toBe(200)

  return answer.body.sessions
}

function entries(events: LoggedEvent[], type: string): LoggedEvent[] {
  return events.filter(event => event.type === type)
}

describe('the app\'s own sign-out', () => {
  test('ends the session\'s record, which is no longer listed', async () => {
    const user = await createUser()
    const first = new Browser()
    const second = new Browser(undefined, 'KeyringContract/1.0 (Device 2)')
    await signInWithPassword(first, user)
    await signInWithPassword(second, user)
    expect(await sessions(second)).toHaveLength(2)

    expect((await first.post('/contract/logout')).status).toBe(204)

    expect(await signedIn(first)).toBe(false)
    expect(await signedIn(second)).toBe(true)
    expect(await sessions(second)).toHaveLength(1)
    // Both signed in within the same second, so in either order.
    const reasons = (await sessionRecords(user)).map(record => record.end_reason)
    expect(reasons).toHaveLength(2)
    expect(reasons).toContain('logged_out')
    expect(reasons).toContain(null)
    // Keyring's own sign-out is the one it logs.
    expect(entries(await securityLog(user), 'signed_out')).toHaveLength(0)
  })

  test.if(cookiesOnly)('while impersonating ends the impersonation, and the impersonator\'s own session with it', async () => {
    const admin = await createUser({ name: 'Admin Ada' })
    const { secret } = await addTotp(admin)
    const browser = new Browser()
    expect((await browser.post('/login', { email: admin.email, password: admin.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })).status).toBe(200)
    const user = await createUser({ name: 'Taylor' })
    expect((await browser.post(`/impersonate/${user.id}`)).status).toBe(200)

    expect((await browser.post('/contract/logout')).status).toBe(204)

    expect(await signedIn(browser)).toBe(false)
    expect((await sessionRecords(user)).map(record => record.end_reason)).toEqual(['logged_out'])
    expect((await sessionRecords(admin)).map(record => record.end_reason)).toEqual(['impersonation_ended'])
    expect(entries(await securityLog(user), 'impersonation_ended')[0]!.meta).toMatchObject({ reason: 'signed_out', returned: false })
    expect(entries(await securityLog(admin), 'impersonation_ended')[0]!.meta).toMatchObject({ reason: 'signed_out', role: 'impersonator' })
  })
})
