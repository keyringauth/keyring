import { describe, expect, test } from 'bun:test'
import { Browser, cookiesOnly } from '../src/browser'
import { codeFor, RFC_3339, sessionCookie, signedIn, signInWithPassword } from '../src/flows'
import { addTotp, createUser, mailTo, securityLog, type SentMail, type TotpSecret, type User } from '../src/hooks'

// Changing the email address: the new address confirms it, the current one
// too, and the old address can undo it for a while afterwards, during
// which nobody else can take it. Nothing tells whoever asks whether the
// new address has an account. What can stand in for the current address is
// in account-changes.test.ts.

const CONFIRM_SUBJECT = 'Confirm your new email address'
const NOTICE_SUBJECT = 'Your email address is being changed'
const IN_USE_SUBJECT = 'Someone tried to use your email address'

function newAddress(): string {
  return `changed-${crypto.randomUUID()}@example.test`
}

/** Every link on the server in an email whose path starts with `path`. */
function linksIn(mail: SentMail, path: string): string[] {
  const body = `${mail.text ?? ''}\n${mail.html ?? ''}`
  const links = new Set<string>()

  for (const match of body.matchAll(/https?:\/\/[^\s"'<>)\]]+/g)) {
    const url = new URL(match[0].replaceAll('&amp;', '&'))

    if (url.pathname.startsWith(path)) {
      links.add(url.pathname)
    }
  }

  return [...links]
}

/** The email with this subject sent to an address, waiting for it. */
async function mailed(email: string, subject: string): Promise<SentMail> {
  for (let attempt = 0; attempt < 40; attempt++) {
    const found = (await mailTo(email)).find(sent => sent.subject === subject)

    if (found !== undefined) {
      return found
    }

    await Bun.sleep(50)
  }

  throw new Error(`No email "${subject}" arrived at ${email}.`)
}

/** Open an emailed link's page, and press its button. */
async function press(browser: Browser, link: string) {
  const page = await browser.get(link)

  expect(page.status).toBe(200)
  expect(page.body.page).toBe('email-change')

  return await browser.post(page.body.props.url, { token: page.body.props.token })
}

/** A user signed in with a password alone, who asks for a new address. */
async function asked(): Promise<{ user: User, here: Browser, email: string }> {
  const user = await createUser()
  const here = new Browser()
  await signInWithPassword(here, user)
  const email = newAddress()

  const answer = await here.post('/user/email', { email })

  expect(answer.status).toBe(200)
  expect(answer.body).toEqual({ status: 'email-change-requested', message: expect.any(String) })

  return { user, here, email }
}

/** A user with an authenticator app they've had for a month, signed in with it. */
async function signedInWithApp(): Promise<{ user: User, secret: TotpSecret, here: Browser }> {
  const user = await createUser()
  const secret = await addTotp(user, { addedDaysAgo: 30 })
  const here = new Browser()

  expect((await here.post('/login', { email: user.email, password: user.password })).status).toBe(202)
  const answer = await here.post('/login/challenge/totp', { code: await codeFor(here, secret.secret) })
  expect(answer.status).toBe(200)

  return { user, secret, here }
}

/** Confirm a change from every address that was asked to, the last one in this browser. */
async function confirmed(here: Browser, user: User, email: string): Promise<void> {
  const links = [
    ...linksIn(await mailed(user.email, NOTICE_SUBJECT), '/email-changes/').filter(link => link.includes('/confirm/')),
    ...linksIn(await mailed(email, CONFIRM_SUBJECT), '/email-changes/'),
  ]

  for (const link of links) {
    const answer = await press(here, link)
    expect(answer.body.status).toBe(link === links.at(-1) ? 'email-changed' : 'email-change-confirmed')
  }
}

/** A change that's been applied, for a user with an authenticator app. */
async function applied(): Promise<{ user: User, here: Browser, email: string }> {
  const { user, here } = await signedInWithApp()
  const email = newAddress()

  expect((await here.post('/user/email', { email })).status).toBe(200)
  await confirmed(here, user, email)

  return { user, here, email }
}

describe('changing the email address', () => {
  test('both addresses confirm, and then the new one signs in', async () => {
    const { user, here, email } = await asked()
    const elsewhere = new Browser()
    await signInWithPassword(elsewhere, user)
    const copy = here.copy()

    const pending = await here.get('/user/email')
    expect(pending.status).toBe(200)
    expect(pending.body).toEqual({
      pending: { email, confirmed: false, needsCurrentConfirmation: true, expiresAt: expect.stringMatching(RFC_3339) },
    })

    // The new address is asked to confirm, and the current one is told,
    // with a link to undo it and one to confirm from there too.
    const confirmLinks = linksIn(await mailed(email, CONFIRM_SUBJECT), '/email-changes/')
    expect(confirmLinks).toEqual([expect.stringMatching(/^\/email-changes\/[0-9a-z]{26}\/confirm\/\S+$/)])

    const notice = await mailed(user.email, NOTICE_SUBJECT)
    const noticeLinks = linksIn(notice, '/email-changes/')
    expect(noticeLinks.filter(link => link.includes('/revert/'))).toHaveLength(1)
    expect(noticeLinks.filter(link => link.includes('/confirm/'))).toHaveLength(1)

    // The page an emailed link opens changes nothing.
    const page = await new Browser().get(confirmLinks[0]!)
    expect(page.status).toBe(200)
    expect(page.body).toEqual({
      page: 'email-change',
      props: { action: 'confirm', url: expect.stringMatching(/^\/email-changes\/[0-9a-z]{26}\/confirm$/), token: expect.any(String) },
    })
    expect((await here.get('/user/email')).body.pending.confirmed).toBe(false)

    // The new address confirms, from a browser that isn't signed in.
    const first = await press(new Browser(), confirmLinks[0]!)
    expect(first.status).toBe(200)
    expect(first.body).toEqual({ status: 'email-change-confirmed', message: expect.any(String), page: 'login', redirect: expect.any(String) })
    expect((await here.get('/user/email')).body.pending).toMatchObject({ confirmed: true, needsCurrentConfirmation: true })

    // Then the current one, from the signed-in browser, which applies it.
    const second = await press(here, noticeLinks.find(link => link.includes('/confirm/'))!)
    expect(second.status).toBe(200)
    expect(second.body).toEqual({ status: 'email-changed', message: expect.any(String), redirect: expect.any(String) })
    expect((await here.get('/user/email')).body).toEqual({ pending: null })

    // This browser carries on, on a new session; the others are signed out.
    expect(await signedIn(here)).toBe(true)
    expect((await copy.get('/user/sessions')).status).toBe(401)
    expect((await elsewhere.get('/user/sessions')).status).toBe(401)

    expect((await new Browser().post('/login', { email: user.email, password: user.password })).status).toBe(422)
    expect((await new Browser().post('/login', { email, password: user.password })).status).toBe(200)

    const types = (await securityLog({ ...user, email })).map(event => event.type)
    expect(types).toContain('email_change_requested')
    expect(types).toContain('email_changed')

    // Both addresses are told it changed.
    await mailed(email, 'Your email address was changed')
    await mailed(user.email, 'Your email address was changed')
  })

  test.if(cookiesOnly)('a remembered browser that confirms the change stays remembered', async () => {
    const user = await createUser()
    const here = new Browser()
    expect((await here.post('/login', { email: user.email, password: user.password, remember: true })).status).toBe(200)
    const email = newAddress()
    expect((await here.post('/user/email', { email })).status).toBe(200)

    await confirmed(here, user, email)
    here.cookies.delete(sessionCookie())

    expect(await signedIn(here)).toBe(true)
  })

  test('a sign in that was waiting for its second factor is over once the address moves', async () => {
    const { user, here } = await signedInWithApp()
    const email = newAddress()

    const pendingLogin = new Browser()
    expect((await pendingLogin.post('/login', { email: user.email, password: user.password })).status).toBe(202)

    expect((await here.post('/user/email', { email })).status).toBe(200)
    await confirmed(here, user, email)

    const challenge = await pendingLogin.get('/login/challenge')
    expect(challenge.status).toBe(422)
    expect(challenge.body.page).toBe('login')
  })

  test('the old address can undo it, which signs out everywhere', async () => {
    const { user, here, email } = await applied()
    const revert = linksIn(await mailed(user.email, NOTICE_SUBJECT), '/email-changes/').find(link => link.includes('/revert/'))!

    const page = await new Browser().get(revert)
    expect(page.body.props).toMatchObject({ action: 'revert', url: expect.stringMatching(/\/revert$/) })

    const answer = await press(new Browser(), revert)
    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'email-change-reverted', message: expect.any(String), page: 'forgot-password', redirect: expect.any(String) })

    expect((await here.get('/user/sessions')).status).toBe(401)
    expect((await new Browser().post('/login', { email, password: user.password })).status).toBe(422)

    // The old address is back. The account's app came before the change,
    // so it stays.
    const browser = new Browser()
    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)

    const log = await securityLog(user)
    expect(log.find(event => event.type === 'email_change_reverted')).toMatchObject({ severity: 'warning' })
    await mailed(user.email, 'Your email address change was undone')
    await mailed(email, 'Your email address change was undone')

    // The link works once.
    expect((await press(new Browser(), revert)).body).toMatchObject({ status: 'email-change-invalid', page: 'login' })
  })

  test('the old address stays reserved while the change can be undone', async () => {
    const { user } = await applied()
    const password = 'violet hammock gravel tundra'

    const answer = await new Browser().post('/register', { name: 'Ada Example', email: user.email, password, password_confirmation: password })

    expect(answer.status).toBe(200)
    expect(answer.body.status).toBe('registration-received')

    // Answered as an address that has an account.
    const mail = await mailed(user.email, 'You already have an account')
    expect(linksIn(mail, '/email/verify/')).toEqual([])
  })

  test('a taken address is answered the same, and its owner is told instead', async () => {
    const owner = await createUser()
    const user = await createUser()
    const here = new Browser()
    await signInWithPassword(here, user)

    const answer = await here.post('/user/email', { email: owner.email })

    expect(answer.status).toBe(200)
    expect(answer.body.status).toBe('email-change-requested')
    expect((await here.get('/user/email')).body.pending).toMatchObject({ email: owner.email })

    const mail = await mailed(owner.email, IN_USE_SUBJECT)
    expect(linksIn(mail, '/email-changes/')).toEqual([])
    await mailed(user.email, NOTICE_SUBJECT)
  })

  test('a wrong token does nothing, and a change nobody asked for is a 404', async () => {
    const { user, email } = await asked()
    const link = linksIn(await mailed(email, CONFIRM_SUBJECT), '/email-changes/')[0]!
    const url = link.replace(/\/[^/]+$/, '')

    const wrong = await new Browser().post(url, { token: 'not-the-token' })
    expect(wrong.status).toBe(200)
    expect(wrong.body).toMatchObject({ status: 'email-change-invalid', page: 'login' })
    expect((await securityLog(user)).find(event => event.type === 'link_refused')).toMatchObject({
      meta: { link: 'email_change_confirm', reason: 'token' },
    })

    expect((await new Browser().post('/email-changes/01jbzzzzzzzzzzzzzzzzzzzzzz/confirm', { token: 'x' })).status).toBe(404)
    expect((await new Browser().post('/email-changes/01jbzzzzzzzzzzzzzzzzzzzzzz/revert', { token: 'x' })).status).toBe(404)
    expect((await new Browser().get('/email-changes/01jbzzzzzzzzzzzzzzzzzzzzzz/confirm/x')).status).toBe(404)

    // The right token still works.
    expect((await press(new Browser(), link)).body.status).toBe('email-change-confirmed')
  })

  test('cancelling it, or changing the password, ends the change', async () => {
    const { here, email } = await asked()

    const cancelled = await here.delete('/user/email')
    expect(cancelled.status).toBe(200)
    expect(cancelled.body).toEqual({ status: 'email-change-cancelled', message: expect.any(String) })
    expect((await here.get('/user/email')).body).toEqual({ pending: null })

    const link = linksIn(await mailed(email, CONFIRM_SUBJECT), '/email-changes/')[0]!
    expect((await press(new Browser(), link)).body.status).toBe('email-change-invalid')

    const again = await asked()
    const password = 'saffron kettle orbit meadow'
    const changed = await again.here.put('/user/password', { current_password: again.user.password, password, password_confirmation: password })
    expect(changed.status).toBe(200)
    expect((await again.here.get('/user/email')).body).toEqual({ pending: null })
  })

  test('asking needs a recent verification, and a guest can\'t ask', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    browser.travel(16 * 60)
    const stale = await browser.post('/user/email', { email: newAddress() })
    expect(stale.status).toBe(423)
    expect(stale.body.page).toBe('confirm')

    expect((await new Browser().post('/user/email', { email: newAddress() })).status).toBe(401)
    expect((await new Browser().get('/user/email')).status).toBe(401)
  })

  test('something that isn\'t an address is refused', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const answer = await browser.post('/user/email', { email: 'not an address' })

    expect(answer.status).toBe(422)
    expect(answer.body.errors.email).toEqual([expect.any(String)])
  })

  test('an account is mailed for five changes an hour', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    for (let asked = 0; asked < 5; asked++) {
      expect((await browser.post('/user/email', { email: newAddress() })).status).toBe(200)
    }

    const refused = await browser.post('/user/email', { email: newAddress() })
    expect(refused.status).toBe(429)
    expect(refused.body.errors.email).toEqual([expect.any(String)])
    expect(refused.body.reason).toBe('throttled')
  })

  // Impersonation is refused over a bearer token (bearer-tokens.test.ts).
  test.if(cookiesOnly)('someone impersonating the user can see the change, but not ask for or cancel one', async () => {
    const admin = await createUser({ name: 'Admin Ada' })
    const secret = await addTotp(admin)
    const browser = new Browser()
    expect((await browser.post('/login', { email: admin.email, password: admin.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret.secret) })).status).toBe(200)
    const user = await createUser({ name: 'Taylor' })
    expect((await browser.post(`/impersonate/${user.id}`)).status).toBe(200)

    for (const answer of [
      await browser.post('/user/email', { email: newAddress() }),
      await browser.delete('/user/email'),
    ]) {
      expect(answer.status).toBe(403)
      expect(answer.body).toEqual({ status: 'impersonating', message: expect.any(String) })
    }

    expect((await browser.get('/user/email')).body).toEqual({ pending: null })
  })
})
