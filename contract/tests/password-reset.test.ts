import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { signedIn, signInWithPassword } from '../src/flows'
import { createUser, latestLinkTo, linkIn, mailTo, securityLog, type User } from '../src/hooks'

// Forgotten passwords: the same answer for every address, a link emailed
// to the account's, no sign in, and every session signed out afterwards.

const NEW_PASSWORD = 'saffron kettle orbit meadow'

/** Ask for a reset link for the user, and read it from their email. */
async function resetLink(user: User): Promise<{ token: string, email: string, path: string }> {
  const answer = await new Browser().post('/forgot-password', { email: user.email })
  expect(answer.status).toBe(200)

  const path = await latestLinkTo(user.email, '/reset-password/')
  expect(path).not.toBeNull()

  const url = new URL(path!, 'http://localhost')

  return { token: url.pathname.split('/').pop()!, email: url.searchParams.get('email')!, path: path! }
}

function reset(link: { token: string, email: string }, password = NEW_PASSWORD) {
  return { token: link.token, email: link.email, password, password_confirmation: password }
}

describe('asking for a reset link', () => {
  test('the page shows no status yet', async () => {
    const answer = await new Browser().get('/forgot-password')

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ page: 'forgot-password', props: { status: null } })
  })

  test('an address with an account is emailed a link', async () => {
    const user = await createUser()

    const answer = await new Browser().post('/forgot-password', { email: user.email })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'reset-link-sent', message: expect.any(String) })

    const [mail] = await mailTo(user.email)
    expect(linkIn(mail!, '/reset-password/')).toMatch(/^\/reset-password\/[0-9a-f]{64}\?email=/)
  })

  test('an address nobody has gets the same answer, and no email', async () => {
    const email = `nobody-${crypto.randomUUID()}@example.test`

    const answer = await new Browser().post('/forgot-password', { email })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'reset-link-sent', message: expect.any(String) })
    expect(await mailTo(email)).toEqual([])
  })

  test('something that isn\'t an address is refused', async () => {
    const answer = await new Browser().post('/forgot-password', { email: 'not an address' })

    expect(answer.status).toBe(422)
    expect(answer.body.errors.email).toEqual([expect.any(String)])
  })
})

describe('resetting the password', () => {
  test('the page the link opens has what it posts back', async () => {
    const user = await createUser()
    const link = await resetLink(user)

    const answer = await new Browser().get(link.path)

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ page: 'reset-password', props: { token: link.token, email: user.email } })
  })

  test('the link sets a new password, signs every session out, and works once', async () => {
    const user = await createUser()
    const elsewhere = new Browser()
    await signInWithPassword(elsewhere, user)
    const link = await resetLink(user)

    const answer = await new Browser().post('/reset-password', reset(link))

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'password-reset', message: expect.any(String), page: 'login', redirect: expect.any(String) })

    // Signed out everywhere, and nobody was signed in by it.
    const after = await elsewhere.get('/user/sessions')
    expect(after.status).toBe(401)
    expect(after.body.status).toBe('signed-out')

    expect((await new Browser().post('/login', { email: user.email, password: user.password })).status).toBe(422)
    expect((await new Browser().post('/login', { email: user.email, password: NEW_PASSWORD })).status).toBe(200)

    const again = await new Browser().post('/reset-password', reset(link, 'another long passphrase here'))
    expect(again.status).toBe(422)
    expect(again.body.errors.email).toEqual([expect.any(String)])

    const logged = (await securityLog(user)).find(event => event.type === 'password_reset')
    expect(logged).toMatchObject({ severity: 'notice', meta: { sign_in_locks_cleared: true } })

    // The owner is told, at the address the link went to.
    const mail = await mailTo(user.email, 3)
    expect(mail.map(sent => sent.subject)).toContain('Your password was changed')
  })

  test('a token that isn\'t the link\'s is refused like any bad one', async () => {
    const user = await createUser()
    const link = await resetLink(user)

    const answer = await new Browser().post('/reset-password', reset({ ...link, token: 'f'.repeat(64) }))

    expect(answer.status).toBe(422)
    expect(answer.body.errors.email).toEqual([expect.any(String)])
    expect(await signedIn(new Browser())).toBe(false)

    // The link still works.
    expect((await new Browser().post('/reset-password', reset(link))).status).toBe(200)
  })

  test('an address nobody has is refused as a bad token', async () => {
    const answer = await new Browser().post('/reset-password', reset({ token: 'f'.repeat(64), email: `nobody-${crypto.randomUUID()}@example.test` }))

    expect(answer.status).toBe(422)
    expect(answer.body.errors.email).toEqual([expect.any(String)])
  })

  test('the new password is the app\'s action\'s to check, once the token is accepted', async () => {
    const user = await createUser()
    const link = await resetLink(user)

    const answer = await new Browser().post('/reset-password', reset(link, 'short'))

    expect(answer.status).toBe(422)
    expect(answer.body.errors.password).toEqual(expect.any(Array))
  })

  test('a form without its fields is refused on each', async () => {
    const answer = await new Browser().post('/reset-password', {})

    expect(answer.status).toBe(422)
    expect(Object.keys(answer.body.errors)).toEqual(expect.arrayContaining(['token', 'email', 'password']))
  })
})
