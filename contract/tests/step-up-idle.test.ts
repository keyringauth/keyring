import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { signedIn, signInWithPassword } from '../src/flows'
import { createUser, securityLog, type User } from '../src/hooks'

// A session that moves to a new record mid-request, as a risk step-up on a
// signed-in request moves it, near the idle limit: the request moving it is
// using it, so the new record counts as used now. Two hours idle ends a
// session signed in with a password alone, as the contract apps have it.

const SIGNALS = 'X-Keyring-Test-Signals'

const SAFARI_ON_MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15'
const FIREFOX_ON_WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0'

const MINUTE = 60

/** The user's risk entries, oldest first. */
async function riskEntries(user: User) {
  return (await securityLog(user)).filter(event => event.type.startsWith('risk_'))
}

describe('a step-up near the idle limit', () => {
  test('counts as using the session', async () => {
    const user = await createUser()
    const browser = new Browser(undefined, SAFARI_ON_MAC)
    await signInWithPassword(browser, user)

    // A minute short of the limit, the session's cookie turns up in another
    // browser, which steps it up onto a new record.
    const moved = browser.copy(FIREFOX_ON_WINDOWS).travel(119 * MINUTE)

    expect((await moved.get('/user/sessions', { [SIGNALS]: 'session_fingerprint_changed' })).status).toBe(200)
    expect(await riskEntries(user)).toEqual([expect.objectContaining({ type: 'risk_step_up', meta: expect.objectContaining({ checkpoint: 'request' }) })])

    // Two minutes on: 121 minutes since signing in, but two since the
    // step-up used it.
    moved.travel(2 * MINUTE)

    expect(await signedIn(moved)).toBe(true)
  })

  test('doesn\'t bring back a session that has idled out', async () => {
    const user = await createUser()
    const browser = new Browser(undefined, SAFARI_ON_MAC)
    await signInWithPassword(browser, user)

    const moved = browser.copy(FIREFOX_ON_WINDOWS).travel(121 * MINUTE)

    expect((await moved.get('/user/sessions', { [SIGNALS]: 'session_fingerprint_changed' })).status).toBe(401)
    expect(await signedIn(moved)).toBe(false)

    browser.travel(121 * MINUTE)

    expect(await signedIn(browser)).toBe(false)
  })
})
