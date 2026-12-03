import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { baseUrl } from '../src/config'
import { signInWithPassword } from '../src/flows'
import { createUser, requirePasswordChange } from '../src/hooks'

// A user held until they choose a new password, who has no second factor,
// on pages behind keyring.enrolled: the contract apps' `/settings/password`
// (their password_change_url) and `/settings/security` (their
// enrollment_url) sit behind it. The hold sends the enrollment page to the
// password page, so the password page mustn't send them back to enroll.

const NEW_PASSWORD = 'saffron kettle orbit meadow'

const url = (path: string) => baseUrl() + path

describe('a held user without a second factor', () => {
  test('reaches the password page instead of going round in a loop', async () => {
    const user = await createUser()
    await requirePasswordChange(user)
    const browser = new Browser()
    await signInWithPassword(browser, user)

    // The enrollment page is held, as every page but the password one is.
    const enrollment = await browser.get('/settings/security')

    expect(enrollment.status).toBe(403)
    expect(enrollment.body).toEqual({ status: 'change-password', message: expect.any(String), redirect: '/settings/password' })
    expect((await browser.visit('GET', '/settings/security')).headers.get('location')).toBe(url('/settings/password'))

    const password = await browser.get('/settings/password')

    expect(password.status).toBe(200)
    expect(password.body).toEqual({ page: 'settings.password' })
    expect((await browser.visit('GET', '/settings/password')).status).toBe(200)

    // Any other page behind keyring.enrolled is still held.
    expect((await browser.get('/enrolled')).body.status).toBe('change-password')
  })

  test('is asked to enroll once the password is changed', async () => {
    const user = await createUser()
    await requirePasswordChange(user)
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const changed = await browser.put('/user/password', { current_password: user.password, password: NEW_PASSWORD, password_confirmation: NEW_PASSWORD })

    expect(changed.status).toBe(200)
    expect(changed.body.status).toBe('password-updated')

    const password = await browser.get('/settings/password')

    expect(password.status).toBe(403)
    expect(password.body).toEqual({ status: 'enroll-first', message: expect.any(String), redirect: '/settings/security' })

    const visited = await browser.visit('GET', '/settings/password')

    expect([302, 303]).toContain(visited.status)
    expect(visited.headers.get('location')).toBe(url('/settings/security'))

    // And the enrollment page itself is let through.
    expect(await browser.get('/settings/security').then(answer => answer.body)).toEqual({ page: 'settings.security' })
  })
})
