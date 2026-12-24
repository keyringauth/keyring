import { describe, expect, test } from 'bun:test'
import { Browser } from '../../src/browser'
import { emailSignIn, signedIn, signInByEmail, signInWithPassword } from '../../src/flows'
import { createUser, latestLinkTo, mailTo, rename, requirePasswordChange, type User } from '../../src/hooks'

// The app's say in who may have a password (`Keyring::allowPasswordsWhen()`,
// `allow_passwords_when()`, `AllowPasswordsWhen`): each contract app says no
// for a user whose name starts with "Keyless", and the name hook renames
// them, turning it off and on again. For a user it says no to, a password
// still stored counts for nothing: it signs nobody in, the routes that set
// or remove one are a 404, and a reset sends nothing. Saying yes again
// brings the stored password back. They sign in with an emailed code
// meanwhile.

const NEW_PASSWORD = 'saffron kettle orbit meadow'

function change(user: User, password = NEW_PASSWORD) {
  return { current_password: user.password, password, password_confirmation: password }
}

function expectWrongPassword(answer: { status: number, body: any }) {
  expect(answer.status).toBe(422)
  expect(answer.body).toEqual({ message: expect.any(String), errors: { email: [expect.any(String)] }, reason: 'invalid_credentials' })
}

describe.skipIf(!emailSignIn)('who may have a password', () => {
  test('a stored password signs in nobody the app gives no password, refused as a wrong one', async () => {
    const user = await createUser({ name: 'Keyless Kim' })
    const browser = new Browser()

    expectWrongPassword(await browser.post('/login', { email: user.email, password: user.password }))
    expect(await signedIn(browser)).toBe(false)

    // They sign in by email instead.
    expect((await signInByEmail(browser, user.email)).status).toBe(200)
  })

  test('saying yes again brings the stored password back', async () => {
    const user = await createUser({ name: 'Keyless Kim' })

    expectWrongPassword(await new Browser().post('/login', { email: user.email, password: user.password }))

    await rename(user, 'Contract User')

    await signInWithPassword(new Browser(), user)

    await rename(user, 'Keyless Kim')

    expectWrongPassword(await new Browser().post('/login', { email: user.email, password: user.password }))
  })

  test('setting and removing a password are a 404 for them', async () => {
    const user = await createUser({ name: 'Keyless Kim' })
    const browser = new Browser()
    expect((await signInByEmail(browser, user.email)).status).toBe(200)

    expect((await browser.put('/user/password', change(user))).status).toBe(404)
    expect((await browser.put('/user/password', { password: NEW_PASSWORD, password_confirmation: NEW_PASSWORD })).status).toBe(404)
    expect((await browser.delete('/user/password', { current_password: user.password })).status).toBe(404)
  })

  test('turned off during a session, the routes are a 404 at once, and turned on they answer again', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    await rename(user, 'Keyless Kim')

    expect((await browser.put('/user/password', change(user))).status).toBe(404)
    expect((await browser.delete('/user/password', { current_password: user.password })).status).toBe(404)
    // The session itself carries on.
    expect(await signedIn(browser)).toBe(true)

    await rename(user, 'Contract User')

    expect((await browser.put('/user/password', change(user))).status).toBe(200)
  })

  test('a reset sends them nothing, with the usual answer', async () => {
    const user = await createUser({ name: 'Keyless Kim' })

    const asked = await new Browser().post('/forgot-password', { email: user.email })

    expect(asked.status).toBe(200)
    expect(asked.body).toEqual({ status: 'reset-link-sent', message: expect.any(String) })
    // mailTo() waits for one to arrive, which none does.
    expect(await mailTo(user.email)).toEqual([])
  })

  test('a reset link sent before the password was turned off is refused', async () => {
    const user = await createUser()
    expect((await new Browser().post('/forgot-password', { email: user.email })).status).toBe(200)
    const path = await latestLinkTo(user.email, '/reset-password/')
    expect(path).not.toBeNull()
    const url = new URL(path!, 'http://localhost')
    const token = url.pathname.split('/').pop()!

    await rename(user, 'Keyless Kim')

    const reset = await new Browser().post('/reset-password', { token, email: user.email, password: NEW_PASSWORD, password_confirmation: NEW_PASSWORD })
    expect(reset.status).toBe(422)
    expect(reset.body.errors.email).toEqual([expect.any(String)])

    // Nothing changed: back on, the old password still works.
    await rename(user, 'Contract User')
    await signInWithPassword(new Browser(), user)
  })

  test('nobody holds them until they change a password they may not have', async () => {
    const user = await createUser({ name: 'Keyless Kim' })

    expect(await requirePasswordChange(user, 'Found in a breach')).toBe(false)

    await rename(user, 'Contract User')

    expect(await requirePasswordChange(user, 'Found in a breach')).toBe(true)
  })
})
