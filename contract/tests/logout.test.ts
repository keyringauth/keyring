import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { sessionCookie, signedIn, signInWithPassword } from '../src/flows'
import { createUser } from '../src/hooks'

describe('signing out', () => {
  test('answers 204 and leaves the browser signed out, on a new session', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)
    const before = browser.cookies.get(sessionCookie())!.value

    const answer = await browser.post('/logout')

    expect(answer.status).toBe(204)
    expect(answer.body).toBeNull()
    expect(browser.cookies.get(sessionCookie())?.value).not.toBe(before)
    expect(await signedIn(browser)).toBe(false)
  })

  test('ends the session for any copy of its cookies too', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)
    const copy = browser.copy('KeyringContract/1.0 (Copy)')

    expect((await browser.post('/logout')).status).toBe(204)

    expect(await signedIn(copy)).toBe(false)
  })

  test('only ends this browser\'s session', async () => {
    const user = await createUser()
    const first = new Browser()
    const second = new Browser(undefined, 'KeyringContract/1.0 (Device 2)')
    await signInWithPassword(first, user)
    await signInWithPassword(second, user)

    await first.post('/logout')

    expect(await signedIn(second)).toBe(true)
  })

  test('a guest signing out gets the 401 any signed-in route gives', async () => {
    const answer = await new Browser().post('/logout')

    expect(answer.status).toBe(401)
    expect(answer.body).toEqual({ message: expect.any(String) })
  })
})
