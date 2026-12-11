import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, signedIn } from '../src/flows'
import {
  addEmailCode,
  addRecoveryCodes,
  addTotp,
  addUnregisteredFactor,
  createUser,
  latestCodeTo,
  mailTo,
  securityLog,
  sessionRecords,
  type SentMail,
  type User,
} from '../src/hooks'
import { type Account, PROVIDER, signIn } from '../src/idp'
import { VirtualPasskey } from '../src/passkey'

// Cross-feature ("kitchen-sink") contract tests: one account holding many
// factors at once (password, SSO link, TOTP, recovery codes, passkey,
// confirmed & unconfirmed email-code, and shared-DB unregistered rows),
// exercised across sign-in, passkey excludeCredentials, step-up, freeze skips,
// email change & revert, removal cascades, and fail-closed shared-DB checks.

const CONFIRM_SUBJECT = 'Confirm your new email address'
const NOTICE_SUBJECT = 'Your email address is being changed'

let subjects = 0

function idpAccount(): Account {
  const subject = `kitchen-${crypto.randomUUID()}-${++subjects}`

  return { subject, email: `${subject}@idp.test` }
}

function pathOf(url: string): string {
  const parsed = new URL(url)

  return parsed.pathname + parsed.search
}

async function signInWithPasskey(browser: Browser, key: VirtualPasskey) {
  const options = await browser.get('/login/passkey/options')
  expect(options.status).toBe(200)

  const answer = await browser.post('/login/passkey', { credential: await key.assert(options.body.options) })
  expect(answer.status).toBe(200)
  expect(answer.body.status).toBe('authenticated')

  return answer
}

async function linkSso(browser: Browser, as: Account, password?: string) {
  const begun = await browser.post('/user/authenticators/sso', {
    provider: PROVIDER,
    ...(password === undefined ? {} : { password }),
  })
  expect(begun.status).toBe(200)

  const linked = await browser.get(signIn(begun.body.enrollment.url, { ...as, clock: browser.clock }))
  expect(linked.status).toBe(200)
  expect(linked.body.status).toBe('authenticator-added')

  return linked.body.authenticator.id as string
}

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

function linksIn(mail: SentMail, prefix: string): string[] {
  const body = `${mail.text ?? ''}\n${mail.html ?? ''}`
  const found = new Set<string>()

  for (const match of body.matchAll(/https?:\/\/[^\s"'<>)\]]+/g)) {
    const url = new URL(match[0].replaceAll('&amp;', '&'))

    if (url.pathname.startsWith(prefix)) {
      found.add(url.pathname)
    }
  }

  return [...found]
}

async function pressEmailChangeLink(browser: Browser, link: string) {
  const page = await browser.get(link)
  expect(page.status).toBe(200)
  expect(page.body.page).toBe('email-change')

  return await browser.post(page.body.props.url, { token: page.body.props.token })
}

async function challengeFactorId(user: User, factor: string): Promise<string> {
  const probe = new Browser()
  expect((await probe.post('/login', { email: user.email, password: user.password })).status).toBe(202)
  const page = await probe.get(`/login/challenge/${factor}`)
  expect(page.status).toBe(200)

  return page.body.props.authenticator.id as string
}

describe('cross-feature kitchen-sink accounts', () => {
  test('password, SSO, TOTP, recovery, passkey, and confirmed/unconfirmed email-code coexist on sign-in, excludeCredentials, and management', async () => {
    const user = await createUser()
    await addTotp(user, { addedDaysAgo: 8 })
    const codes = await addRecoveryCodes(user, { addedDaysAgo: 8 })
    const key = await VirtualPasskey.for(user, { addedDaysAgo: 8 })
    await addEmailCode(user, { addedDaysAgo: 8 })
    const unconfirmedId = await addEmailCode(user, { unconfirmed: true })

    // Passkey sign-in reaches AAL2 in one step and links an SSO identity.
    const browser = new Browser()
    await signInWithPasskey(browser, key)
    const as = idpAccount()
    const ssoId = await linkSso(browser, as)

    // Starting a new passkey enrollment excludes ONLY the passkey, never the SSO link.
    const begun = await browser.post('/user/authenticators/passkey', {})
    expect(begun.status).toBe(200)
    const excludedIds = (begun.body.enrollment.options.excludeCredentials as Array<{ id: string }>).map(d => d.id)
    expect(excludedIds).toEqual([key.id])

    // Non-answering SSO link cannot be marked default; unconfirmed email-code can be renamed and deleted.
    expect((await browser.patch(`/user/authenticators/${ssoId}`, { default: true })).status).toBe(422)
    expect((await browser.patch(`/user/authenticators/${unconfirmedId}`, { name: 'Stale code' })).status).toBe(200)
    expect((await browser.delete(`/user/authenticators/${unconfirmedId}`)).status).toBe(200)
    expect((await browser.delete(`/user/authenticators/${unconfirmedId}`)).status).toBe(404)

    // Password sign-in offers AAL2 factors and hides email-code & SSO on /login/challenge.
    const pwBrowser = new Browser()
    expect((await pwBrowser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    const challenge = await pwBrowser.get('/login/challenge')
    expect(challenge.status).toBe(200)
    const offered = [
      challenge.body.props.factor,
      ...(challenge.body.props.alternatives as Array<{ factor: string }>).map(a => a.factor),
    ]
    expect(offered).toContain('totp')
    expect(offered).toContain('passkey')
    expect(offered).toContain('recovery')
    expect(offered).not.toContain('email-code')
    expect(offered).not.toContain('sso')
    expect((await pwBrowser.post('/login/challenge/email-code/send')).status).toBe(404)

    // SSO sign-in on a fresh browser requires a second factor and completes with a recovery code.
    const ssoBrowser = new Browser()
    const redirect = await ssoBrowser.get(`/auth/${PROVIDER}/redirect`)
    expect(redirect.status).toBe(200)
    const callback = await ssoBrowser.get(signIn(redirect.body.url, { ...as, clock: ssoBrowser.clock }))
    expect(callback.status).toBe(202)

    const finished = await ssoBrowser.post('/login/challenge/recovery', { code: codes[0] })
    expect(finished.status).toBe(200)
    expect(finished.body.status).toBe('authenticated')
    expect(await signedIn(ssoBrowser)).toBe(true)

    const signedInEvent = (await securityLog(user)).filter(e => e.type === 'signed_in').at(-1)
    expect(signedInEvent?.meta?.factors).toEqual(['sso', 'recovery'])
  })

  test('step-up via SSO reauth plus TOTP rotates the session across cookie and bearer', async () => {
    const user = await createUser()
    const totp = await addTotp(user, { addedDaysAgo: 8 })
    await addRecoveryCodes(user, { addedDaysAgo: 8 })

    const browser = new Browser()
    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, totp.secret) })).status).toBe(200)

    const as = idpAccount()
    await linkSso(browser, as)

    // Travel past the 15-minute fresh window so a sensitive route asks to confirm.
    browser.travel(16 * 60)
    const stale = browser.copy()
    expect((await browser.delete('/user/sessions')).status).toBe(423)

    // First step: re-authenticate at the SSO provider.
    const ssoConfirm = await browser.get('/confirm/sso')
    expect(ssoConfirm.status).toBe(200)
    const away = await browser.get(pathOf(ssoConfirm.body.props.challenge.url))
    expect(away.status).toBe(200)
    const firstStep = await browser.get(signIn(away.body.url, { ...as, clock: browser.clock }))
    expect(firstStep.status).toBe(202)

    // Second step: TOTP completes the step-up and rotates the session.
    const confirmed = await browser.post('/confirm/totp', { code: await codeFor(browser, totp.secret) })
    expect(confirmed.status).toBe(200)
    expect(confirmed.body.status).toBe('authenticated')

    expect(await signedIn(browser)).toBe(true)
    expect(await signedIn(stale)).toBe(false)
    expect((await browser.delete('/user/sessions')).status).toBe(200)
  })

  test('fresh enrollment freezes established methods and password removal; established passkey proof lifts freeze for the exact target only', async () => {
    const user = await createUser()
    await addTotp(user, { addedDaysAgo: 8 })
    await addRecoveryCodes(user, { addedDaysAgo: 8 })
    const key = await VirtualPasskey.for(user, { addedDaysAgo: 8 })
    const establishedTotpId = await challengeFactorId(user, 'totp')

    const browser = new Browser()
    await signInWithPasskey(browser, key)

    // Enroll a brand-new second TOTP, freezing established methods and password removal.
    const begun = await browser.post('/user/authenticators/totp', {})
    expect(begun.status).toBe(200)
    const added = await browser.post('/user/authenticators/totp/confirm', {
      code: await codeFor(browser, begun.body.enrollment.secret),
    })
    expect(added.status).toBe(200)
    const freshTotpId = added.body.authenticator.id as string

    // Established TOTP rename and password removal are frozen, offering passkey skip.
    const frozenRename = await browser.patch(`/user/authenticators/${establishedTotpId}`, { name: 'Hijacked' })
    expect(frozenRename.status).toBe(422)
    expect(frozenRename.body.frozen).toMatchObject({ reason: 'new-authenticator', skip: ['passkey'] })

    const frozenPwRemoval = await browser.delete('/user/password', { current_password: user.password })
    expect(frozenPwRemoval.status).toBe(422)
    expect(frozenPwRemoval.body.frozen).toMatchObject({ reason: 'new-authenticator', skip: [] })

    // A passkey proof scoped to removing establishedTotpId cannot be reused for renaming it.
    const wrongOpts = await browser.post('/user/authenticators/passkey/proof-options', {
      action: 'remove',
      target: establishedTotpId,
    })
    expect(wrongOpts.status).toBe(200)
    const wrongUse = await browser.patch(`/user/authenticators/${establishedTotpId}`, {
      name: 'Renamed',
      proof: { factor: 'passkey', credential: await key.assert(wrongOpts.body.options) },
    })
    expect(wrongUse.status).toBe(422)

    // A properly scoped proof removes the established TOTP past the freeze.
    const rightOpts = await browser.post('/user/authenticators/passkey/proof-options', {
      action: 'remove',
      target: establishedTotpId,
    })
    expect(rightOpts.status).toBe(200)
    const removed = await browser.delete(`/user/authenticators/${establishedTotpId}`, {
      proof: { factor: 'passkey', credential: await key.assert(rightOpts.body.options) },
    })
    expect(removed.status).toBe(200)
    expect(removed.body.status).toBe('authenticator-removed')

    // The newly added TOTP can still be removed without a proof.
    expect((await browser.delete(`/user/authenticators/${freshTotpId}`)).status).toBe(200)
  })

  test('email change plus revert restores address, ends sessions, and strips post-change authenticators while keeping established ones', async () => {
    const user = await createUser()
    await addTotp(user, { addedDaysAgo: 8 })
    await addRecoveryCodes(user, { addedDaysAgo: 8 })
    const key = await VirtualPasskey.for(user, { addedDaysAgo: 8 })

    const browser = new Browser()
    await signInWithPasskey(browser, key)

    const nextEmail = `reverted-${crypto.randomUUID()}@example.test`
    expect((await browser.post('/user/email', { email: nextEmail })).status).toBe(200)
    const pending = await browser.get('/user/email')
    expect(pending.body.pending.needsCurrentConfirmation).toBe(false)

    // Confirm the new address.
    const confirmLink = linksIn(await mailed(nextEmail, CONFIRM_SUBJECT), '/email-changes/')[0]!
    const applied = await pressEmailChangeLink(browser, confirmLink)
    expect(applied.status).toBe(200)
    expect(applied.body.status).toBe('email-changed')

    // Add a new TOTP after the email change.
    const begun = await browser.post('/user/authenticators/totp', {})
    expect(begun.status).toBe(200)
    const confirmed = await browser.post('/user/authenticators/totp/confirm', {
      code: await codeFor(browser, begun.body.enrollment.secret),
    })
    expect(confirmed.status).toBe(200)
    const postChangeTotpId = confirmed.body.authenticator.id as string

    // Revert from the link mailed to the original address.
    const notice = await mailed(user.email, NOTICE_SUBJECT)
    const revertLink = linksIn(notice, '/email-changes/').find(link => link.includes('/revert/'))!
    const reverted = await pressEmailChangeLink(new Browser(), revertLink)
    expect(reverted.status).toBe(200)
    expect(reverted.body.status).toBe('email-change-reverted')

    // Session ended, event logged, original passkey still signs in, and post-change TOTP is gone.
    expect(await signedIn(browser)).toBe(false)
    expect((await sessionRecords(user)).some(r => r.ended && r.end_reason === 'email_change_undone')).toBe(true)
    expect((await securityLog(user)).some(e => e.type === 'email_change_reverted')).toBe(true)

    const fresh = new Browser()
    await signInWithPasskey(fresh, key)
    expect((await fresh.delete(`/user/authenticators/${postChangeTotpId}`)).status).toBe(404)
  })

  test('removing AAL2 factors cascades recovery codes, reactivates email-code, and returns to password-only sign-in', async () => {
    const user = await createUser()
    const totp = await addTotp(user, { addedDaysAgo: 8 })
    await addRecoveryCodes(user, { addedDaysAgo: 8 })
    const emailCodeId = await addEmailCode(user, { addedDaysAgo: 8 })
    const totpId = await challengeFactorId(user, 'totp')

    const browser = new Browser()
    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, totp.secret) })).status).toBe(200)

    // Removing the last AAL2 factor requires the password and cascades recovery codes.
    expect((await browser.delete(`/user/authenticators/${totpId}`)).status).toBe(422)
    expect((await browser.delete(`/user/authenticators/${totpId}`, { password: user.password })).status).toBe(200)

    // Email-code (previously hidden beside TOTP) now activates on /login/challenge.
    const emailBrowser = new Browser()
    expect((await emailBrowser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    const page = await emailBrowser.get('/login/challenge')
    expect(page.status).toBe(200)
    expect(page.body.props.factor).toBe('email-code')
    expect(page.body.props.alternatives).toEqual([])

    expect((await emailBrowser.post('/login/challenge/email-code/send')).status).toBe(200)
    const code = await latestCodeTo(user.email, 1)
    expect((await emailBrowser.post('/login/challenge/email-code', { code })).status).toBe(200)
    expect(await signedIn(emailBrowser)).toBe(true)

    // Removing email-code needs no password; password alone now signs in.
    expect((await emailBrowser.delete(`/user/authenticators/${emailCodeId}`)).status).toBe(200)
    const pwOnly = new Browser()
    expect((await pwOnly.post('/login', { email: user.email, password: user.password })).status).toBe(200)
  })

  test('shared-DB unregistered factor fails sign-in and step-up closed', async () => {
    const user = await createUser()
    const totp = await addTotp(user, { addedDaysAgo: 8 })
    await addRecoveryCodes(user, { addedDaysAgo: 8 })

    // Sign in first while all factors are registered, then insert a shared-DB unregistered row.
    const browser = new Browser()
    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, totp.secret) })).status).toBe(200)

    const unknownId = await addUnregisteredFactor(user)

    // A new sign-in fails closed with unavailable.
    const blocked = await new Browser().post('/login', { email: user.email, password: user.password })
    expect(blocked.status).toBe(422)
    expect(blocked.body.reason).toBe('unavailable')

    // Fresh-gated routes fail step-up closed (423) even though the session just signed in.
    const gated = await browser.delete(`/user/authenticators/${unknownId}`)
    expect(gated.status).toBe(423)
    expect(gated.body.page).toBe('confirm')
  })
})
