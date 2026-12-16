import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, signInWithPassword, signUpWithProvider } from '../src/flows'
import { addTotp, createUser, latestLinkTo, support, type User } from '../src/hooks'
import { PROVIDER, signIn } from '../src/idp'
import { VirtualPasskey } from '../src/passkey'

// What can make a change to the account that a recent verification alone
// can't, and what can't: a signature by a passkey the account has had a
// while, for that one change. sequences.test.ts has who can do what over
// several of them.

function newAddress(): string {
  return `changed-${crypto.randomUUID()}@example.test`
}

/** A user with a password and a passkey they've had for a month, signed in with the passkey. */
async function signedInWithPasskey(): Promise<{ user: User, key: VirtualPasskey, here: Browser }> {
  const user = await createUser()
  const key = await VirtualPasskey.for(user, { addedDaysAgo: 30 })

  return { user, key, here: await signInWith(key) }
}

async function signInWith(key: VirtualPasskey): Promise<Browser> {
  const here = new Browser()
  const { options } = (await here.get('/login/passkey/options')).body
  expect((await here.post('/login/passkey', { credential: await key.assert(options) })).status).toBe(200)

  return here
}

/** Add a passkey from the session, with the password. */
async function addPasskey(here: Browser, user: User): Promise<VirtualPasskey> {
  const key = await VirtualPasskey.create()
  const begun = await here.post('/user/authenticators/passkey', { password: user.password })
  expect(begun.status).toBe(200)
  expect((await here.post('/user/authenticators/passkey/confirm', { credential: await key.attest(begun.body.enrollment.options) })).status).toBe(200)

  return key
}

/** The "proof" of a change, signed by the passkey. */
async function signed(here: Browser, key: VirtualPasskey, action: string, target: string) {
  const answer = await here.post('/user/authenticators/passkey/proof-options', { action, target })
  expect(answer.status).toBe(200)

  return { factor: 'passkey', credential: await key.assert(answer.body.options) }
}

describe('another address', () => {
  test('takes the current one to agree, whatever the session proved', async () => {
    const user = await createUser()
    const secret = await addTotp(user, { addedDaysAgo: 30 })
    const here = new Browser()
    await here.post('/login', { email: user.email, password: user.password })
    expect((await here.post('/login/challenge/totp', { code: await codeFor(here, secret.secret) })).status).toBe(200)
    const email = newAddress()

    expect((await here.post('/user/email', { email })).status).toBe(200)

    expect((await here.get('/user/email')).body.pending).toMatchObject({ email, needsCurrentConfirmation: true })
  })

  test('or a signature by a passkey the account has had a while, for that very address', async () => {
    const { user, key, here } = await signedInWithPasskey()
    const email = newAddress()

    const another = await here.post('/user/email', { email, proof: await signed(here, key, 'email', newAddress()) })
    expect(another.status).toBe(422)
    expect(Object.keys(another.body.errors)).toEqual(['proof'])
    expect((await here.get('/user/email')).body.pending).toBeNull()

    expect((await here.post('/user/email', { email, proof: await signed(here, key, 'email', email) })).status).toBe(200)
    expect((await here.get('/user/email')).body.pending).toMatchObject({ email, needsCurrentConfirmation: false })

    // The new address alone confirms it. The current one can undo it.
    const page = await here.get((await latestLinkTo(email, '/email-changes/'))!)
    expect((await here.post(page.body.props.url, { token: page.body.props.token })).body.status).toBe('email-changed')
    expect(await latestLinkTo(user.email, '/email-changes/')).toContain('/revert/')
  })

  test('takes no signature by a passkey that\'s new, and no code from an app', async () => {
    const { user, here } = await signedInWithPasskey()
    const secret = await addTotp(user, { addedDaysAgo: 30 })
    const added = await signInWith(await addPasskey(here, user))
    const email = newAddress()

    const code = await here.post('/user/email', { email, proof: { factor: 'totp', code: await codeFor(here, secret.secret) } })
    expect(code.status).toBe(422)
    expect(Object.keys(code.body.errors)).toEqual(['proof'])

    // It signs in, and doesn't confirm that it's the owner.
    expect((await added.post('/user/authenticators/passkey/proof-options', { action: 'email', target: email })).status).toBe(423)
  })
})

describe('taking a sign-in method off', () => {
  // Support has just taken the phone off that the password could be short beside.
  test('takes a short password, where the account didn\'t count on what goes', async () => {
    const user = await createUser({ password: 'short 10!!' })
    const { secret } = await addTotp(user, { addedDaysAgo: 30 })
    const here = new Browser()
    await here.post('/login', { email: user.email, password: user.password })
    expect((await here.post('/login/challenge/totp', { code: await codeFor(here, secret) })).status).toBe(200)
    const key = await VirtualPasskey.create()
    const begun = await here.post('/user/authenticators/passkey')
    const { id } = (await here.post('/user/authenticators/passkey/confirm', { credential: await key.attest(begun.body.enrollment.options) })).body.authenticator

    const counted = await here.delete(`/user/authenticators/${id}`)
    expect(counted.status).toBe(200)

    const again = await here.post('/user/authenticators/passkey')
    const added = (await here.post('/user/authenticators/passkey/confirm', { credential: await (await VirtualPasskey.create()).attest(again.body.enrollment.options) })).body.authenticator
    await support(user, { removes: 'totp' })
    const there = new Browser()
    await signInWithPassword(there, user)

    const wrong = await there.delete(`/user/authenticators/${added.id}`, { password: 'not that one' })
    expect(wrong.status).toBe(422)
    expect(Object.keys(wrong.body.errors)).toEqual(['password'])
    expect((await there.delete(`/user/authenticators/${added.id}`, { password: user.password })).status).toBe(200)
  })
})

describe('a short password', () => {
  const short = 'short 10!!'

  async function withAppAndNewKey(): Promise<{ user: User, here: Browser }> {
    const user = await createUser()
    const { secret } = await addTotp(user, { addedDaysAgo: 30 })
    const here = new Browser()
    await here.post('/login', { email: user.email, password: user.password })
    expect((await here.post('/login/challenge/totp', { code: await codeFor(here, secret) })).status).toBe(200)
    const begun = await here.post('/user/authenticators/passkey')
    expect((await here.post('/user/authenticators/passkey/confirm', { credential: await (await VirtualPasskey.create()).attest(begun.body.enrollment.options) })).status).toBe(200)

    return { user, here }
  }

  test('is fine in a reset beside a second factor that stays, whatever goes', async () => {
    const { user } = await withAppAndNewKey()
    await new Browser().post('/forgot-password', { email: user.email })
    const token = (await latestLinkTo(user.email, '/reset-password/'))!.match(/reset-password\/([0-9a-f]{64})/)![1]

    expect((await new Browser().post('/reset-password', { token, email: user.email, password: short, password_confirmation: short })).status).toBe(200)
    expect((await new Browser().post('/login', { email: user.email, password: short })).status).toBe(202)
  })

  test('isn\'t fine beside one that doesn\'t count', async () => {
    const { user, here } = await withAppAndNewKey()
    await support(user, { removes: 'totp' })

    const answer = await here.put('/user/password', { current_password: user.password, password: short, password_confirmation: short })
    expect(answer.status).toBe(422)
    expect(Object.keys(answer.body.errors)).toEqual(['password'])
  })
})

describe('a confirm', () => {
  test('starts again once what it still waited for is off the account', async () => {
    const subject = `account-${crypto.randomUUID()}`
    const as = { subject, email: `${subject}@idp.test` }
    const here = new Browser()
    await signUpWithProvider(here, as)
    // What's added in the second of the sign-up is what the account began with as well.
    here.travel(60)
    const begun = await here.post('/user/authenticators/totp')
    expect((await here.post('/user/authenticators/totp/confirm', { code: await codeFor(here, begun.body.enrollment.secret) })).status).toBe(200)
    here.travel(1_000)

    expect((await here.post('/user/authenticators/totp')).status).toBe(423)
    const shown = await here.get('/confirm')
    expect(shown.body.props.factor).toBe('sso')
    const away = await here.get(new URL(shown.body.props.challenge.url).pathname + new URL(shown.body.props.challenge.url).search)
    expect((await here.get(signIn(away.body.url, { ...as, clock: here.clock }))).status).toBe(202)
    expect((await here.get('/confirm')).body.props.factor).toBe('totp')

    await support({ email: as.email }, { removes: 'totp' })

    const page = await here.get('/confirm')
    expect(page.status).toBe(200)
    expect(page.body.props).toMatchObject({ factor: 'sso', alternatives: [] })
  })
})

describe('removing the password', () => {
  test('takes a signature by an old passkey while something new settles in', async () => {
    const { user, key, here } = await signedInWithPasskey()
    await addPasskey(here, user)

    const frozen = await here.delete('/user/password', { current_password: user.password })
    expect(frozen.status).toBe(422)
    expect(frozen.body.frozen).toMatchObject({ reason: 'new-authenticator', skip: ['passkey'] })

    const answer = await here.delete('/user/password', { current_password: user.password, proof: await signed(here, key, 'remove', 'password') })
    expect(answer.status).toBe(200)
    expect(answer.body.status).toBe('password-removed')
  })

  test('takes no current password for one that was set without it', async () => {
    const { user, here } = await signedInWithPasskey()
    const password = 'amber lantern gravel willow'
    expect((await here.delete('/user/password', { current_password: user.password })).status).toBe(200)
    expect((await here.put('/user/password', { password, password_confirmation: password })).status).toBe(200)

    expect((await here.delete('/user/password')).status).toBe(200)

    expect((await new Browser().post('/login', { email: user.email, password })).status).toBe(422)
  })
})

describe('a reset link', () => {
  test('outlives a password change, and is used up once', async () => {
    const user = await createUser()
    await new Browser().post('/forgot-password', { email: user.email })
    const token = (await latestLinkTo(user.email, '/reset-password/'))!.match(/reset-password\/([0-9a-f]{64})/)![1]
    const here = new Browser()
    await signInWithPassword(here, user)
    const changed = 'amber lantern gravel willow'
    expect((await here.put('/user/password', { current_password: user.password, password: changed, password_confirmation: changed })).status).toBe(200)

    const reset = (password: string) => new Browser().post('/reset-password', { token, email: user.email, password, password_confirmation: password })
    expect((await reset('copper meadow thistle harbor')).status).toBe(200)
    expect((await reset('silver orchard pebble lagoon')).status).toBe(422)

    expect((await new Browser().post('/login', { email: user.email, password: 'copper meadow thistle harbor' })).status).toBe(200)
  })
})

describe('an account that nothing can confirm', () => {
  // As X-Keyring-Test-Provider has the suite's provider, where the app takes it.
  test('hears that, with nothing to set up first', async () => {
    const never = { 'X-Keyring-Test-Provider': 'never' }
    const subject = `account-${crypto.randomUUID()}`
    const as = { subject, email: `${subject}@idp.test` }
    await signUpWithProvider(new Browser(), as)

    const here = new Browser()
    const away = await here.get(`/auth/${PROVIDER}/redirect`, never)
    expect((await here.get(signIn(away.body.url, as), never)).status).toBe(200)

    const answer = await here.post('/user/authenticators/totp', {}, never)
    expect(answer.status).toBe(403)
    expect(answer.body).toEqual({ status: 'cannot-confirm', message: expect.any(String) })

    // Signing in through it is enough to end something.
    expect((await here.delete('/user/sessions', undefined, never)).status).toBe(200)
  })
})
