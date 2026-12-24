import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, passkeyProof, signedIn } from '../src/flows'
import {
  addEmailCode,
  addRecoveryCodes,
  addTotp,
  addUnregisteredFactor,
  createUser,
  latestCodeTo,
  latestLinkTo,
  securityLog,
  sessionRecords,
  type User,
} from '../src/hooks'
import { type Account, PROVIDER, signIn } from '../src/idp'
import { VirtualPasskey } from '../src/passkey'

// Exercise sign-in methods together, including rows written by a different
// application sharing the database.
function idpAccount(): Account {
  const subject = `account-${crypto.randomUUID()}`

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

async function linkSso(browser: Browser, as: Account) {
  const begun = await browser.post('/user/authenticators/sso', { provider: PROVIDER })
  expect(begun.status).toBe(200)

  const linked = await browser.get(signIn(begun.body.enrollment.url, { ...as, clock: browser.clock }))
  expect(linked.status).toBe(200)
  expect(linked.body.status).toBe('authenticator-added')

  return linked.body.authenticator.id as string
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

describe('accounts with several sign-in methods', () => {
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

    // Only the passkey belongs in excludeCredentials.
    const begun = await browser.post('/user/authenticators/passkey', {})
    expect(begun.status).toBe(200)
    const excludedIds = (begun.body.enrollment.options.excludeCredentials as Array<{ id: string }>).map(d => d.id)
    expect(excludedIds).toEqual([key.id])

    // Only methods the user can answer may be the default.
    const defaultSso = await browser.patch(`/user/authenticators/${ssoId}`, { default: true })
    expect(defaultSso.status).toBe(422)
    expect(Object.keys(defaultSso.body.errors)).toEqual(['default'])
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

    const linking = new Browser()
    expect((await linking.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await linking.post('/login/challenge/totp', { code: await codeFor(linking, totp.secret) })).status).toBe(200)
    const as = idpAccount()
    await linkSso(linking, as)

    // A new link can't confirm a change until the account counts on it.
    const browser = new Browser().travel(8 * 86400)
    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, totp.secret) })).status).toBe(200)

    // Travel past the 15-minute fresh window so a sensitive route asks to confirm.
    browser.travel(16 * 60)
    expect((await browser.delete('/user/sessions')).status).toBe(423)

    // First step: re-authenticate at the SSO provider.
    const ssoConfirm = await browser.get('/confirm/sso')
    expect(ssoConfirm.status).toBe(200)
    const away = await browser.get(pathOf(ssoConfirm.body.props.challenge.url))
    expect(away.status).toBe(200)
    const firstStep = await browser.get(signIn(away.body.url, { ...as, clock: browser.clock }))
    expect(firstStep.status).toBe(202)

    // Second step: TOTP completes the step-up and rotates the session.
    const stale = browser.copy()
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
    expect(frozenPwRemoval.body.frozen).toMatchObject({ reason: 'new-authenticator', skip: ['passkey'] })

    // A passkey proof scoped to removing establishedTotpId cannot be reused for renaming it.
    const wrongUse = await browser.patch(`/user/authenticators/${establishedTotpId}`, {
      name: 'Renamed',
      proof: await passkeyProof(browser, key, 'remove', establishedTotpId),
    })
    expect(wrongUse.status).toBe(422)
    expect(Object.keys(wrongUse.body.errors)).toEqual(['proof'])

    // A properly scoped proof removes the established TOTP past the freeze.
    const removed = await browser.delete(`/user/authenticators/${establishedTotpId}`, {
      proof: await passkeyProof(browser, key, 'remove', establishedTotpId),
    })
    expect(removed.status).toBe(200)
    expect(removed.body.status).toBe('authenticator-removed')

    // The newly added TOTP can still be removed without a proof.
    expect((await browser.delete(`/user/authenticators/${freshTotpId}`)).status).toBe(200)
  })

  test('email change plus revert restores address, ends sessions, and strips post-change authenticators while keeping established ones', async () => {
    const user = await createUser()
    const originalTotp = await addTotp(user, { addedDaysAgo: 8 })
    const recoveryCodes = await addRecoveryCodes(user, { addedDaysAgo: 8 })
    const key = await VirtualPasskey.for(user, { addedDaysAgo: 8 })

    const browser = new Browser()
    await signInWithPasskey(browser, key)

    const nextEmail = `reverted-${crypto.randomUUID()}@example.test`
    expect((await browser.post('/user/email', { email: nextEmail, proof: await passkeyProof(browser, key, 'email', nextEmail) })).status).toBe(200)
    const pending = await browser.get('/user/email')
    expect(pending.body.pending.needsCurrentConfirmation).toBe(false)

    // Confirm the new address.
    const confirmLink = (await latestLinkTo(nextEmail, '/email-changes/'))!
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
    const revertLink = (await latestLinkTo(user.email, '/email-changes/'))!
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
    for (const factor of ['totp', 'recovery']) {
      const returning = new Browser()
      expect((await returning.post('/login', { email: user.email, password: user.password })).status).toBe(202)
      const code = factor === 'totp' ? await codeFor(returning, originalTotp.secret) : recoveryCodes[0]
      expect((await returning.post(`/login/challenge/${factor}`, { code })).status).toBe(200)
      expect(await signedIn(returning)).toBe(true)
    }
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
    const missing = await browser.delete(`/user/authenticators/${totpId}`)
    expect(missing.status).toBe(422)
    expect(Object.keys(missing.body.errors)).toEqual(['password'])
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

  test('a confirmed factor from another app prevents sign-in and confirmation for changing sign-in methods', async () => {
    const user = await createUser()
    const totp = await addTotp(user, { addedDaysAgo: 8 })
    await addRecoveryCodes(user, { addedDaysAgo: 8 })

    // An unconfirmed row from another app cannot change the factors required here.
    await addUnregisteredFactor(user, { unconfirmed: true })
    const browser = new Browser()
    expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await browser.post('/login/challenge/totp', { code: await codeFor(browser, totp.secret) })).status).toBe(200)

    const unknownId = await addUnregisteredFactor(user)

    // A new sign-in fails closed with unavailable.
    const blocked = await new Browser().post('/login', { email: user.email, password: user.password })
    expect(blocked.status).toBe(422)
    expect(blocked.body.reason).toBe('unavailable')

    // A valid, unused code cannot confirm a change to the sign-in methods.
    const gated = await browser.delete(`/user/authenticators/${unknownId}`)
    expect(gated.status).toBe(423)
    expect(gated.body.page).toBe('confirm')
    browser.travel(60)
    const denied = await browser.post('/confirm/totp', { code: await codeFor(browser, totp.secret) })
    expect(denied.status).toBe(422)
    expect(denied.body.reason).toBe('unavailable')
    expect(Object.keys(denied.body.errors)).toEqual(['code'])
    expect((await browser.delete(`/user/authenticators/${unknownId}`)).status).toBe(423)
  })
})
