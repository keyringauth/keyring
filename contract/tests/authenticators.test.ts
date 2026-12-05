import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { codeFor, RFC_3339, signInWithPassword } from '../src/flows'
import { addEmailCode, addRecoveryCodes, addTotp, codesTo, createUser, latestCodeTo, securityLog, type User } from '../src/hooks'
import { PROVIDER, signIn } from '../src/idp'
import { VirtualPasskey } from '../src/passkey'

// Managing authenticators under /user/authenticators: adding one (begin,
// then confirm), renaming it, choosing the default and removing it, under
// the rules that keep an account usable and a stolen session from taking it
// over. Every route needs a verification from the last 15 minutes, which a
// sign in a moment ago is.

/** Added long enough ago to be established (7 days). */
const ESTABLISHED = { addedDaysAgo: 8 }

/**
 * A validation error on one field, as a 422 answers it, and the reason
 * Keyring gives for the refusal, when it's given here.
 */
function expectError(answer: { status: number, body: any }, field: string, message?: string, reason?: string) {
  expect(answer.status).toBe(422)
  expect(answer.body.errors[field]).toEqual([message ?? expect.any(String)])
  if (reason !== undefined) {
    expect(answer.body.reason).toBe(reason)
  }
}

/** The password, then the app's code: signed in at AAL2. */
async function signInWithCode(browser: Browser, user: User, secret: string) {
  expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)

  const answer = await browser.post('/login/challenge/totp', { code: await codeFor(browser, secret) })

  expect(answer.status).toBe(200)
}

/** Sign in with the passkey alone. */
async function signInWithPasskey(browser: Browser, passkey: VirtualPasskey) {
  const options = (await browser.get('/login/passkey/options')).body.options
  const answer = await browser.post('/login/passkey', { credential: await passkey.assert(options) })

  expect(answer.status).toBe(200)
}

/** The ID of the authenticator the challenge page shows after the password. */
async function shownAfterPassword(user: User): Promise<string> {
  const browser = new Browser()

  expect((await browser.post('/login', { email: user.email, password: user.password })).status).toBe(202)

  return (await browser.get('/login/challenge/totp')).body.props.authenticator.id
}

/** Begin and confirm an authenticator app, and return what confirming answered. */
async function addApp(browser: Browser, body: Record<string, unknown> = {}): Promise<{ answer: any, secret: string }> {
  const begun = await browser.post('/user/authenticators/totp', body)

  expect(begun.status).toBe(200)

  const secret = begun.body.enrollment.secret
  const answer = await browser.post('/user/authenticators/totp/confirm', { code: await codeFor(browser, secret) })

  return { answer, secret }
}

describe('adding an authenticator app', () => {
  test('a password-only account gives its password for its first second factor', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expectError(await browser.post('/user/authenticators/totp', {}), 'password', 'Enter your password to add this sign-in method.')
    expectError(await browser.post('/user/authenticators/totp', { password: 'not the password' }), 'password', 'The password is incorrect.', 'invalid_proof')

    const begun = await browser.post('/user/authenticators/totp', { password: user.password })

    expect(begun.status).toBe(200)
    expect(begun.body).toEqual({
      status: 'enrollment-started',
      message: expect.any(String),
      factor: 'totp',
      enrollment: {
        secret: expect.stringMatching(/^[A-Z2-7]{32}$/),
        algorithm: 'SHA1',
        url: expect.stringMatching(/^otpauth:\/\/totp\/.+\?secret=[A-Z2-7]{32}&issuer=.*&algorithm=SHA1&digits=6&period=30$/),
        qr: expect.stringMatching(/^<svg[\s\S]*<\/svg>$/),
      },
    })

    const types = (await securityLog(user)).map(event => event.type)

    expect(types.filter(type => type === 'enrollment_refused')).toHaveLength(2)
  })

  test('a right code adds it, with recovery codes, and it is asked for at the next sign in', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const begun = await browser.post('/user/authenticators/totp', { password: user.password, name: 'Phone' })
    const secret = begun.body.enrollment.secret

    expectError(await browser.post('/user/authenticators/totp/confirm', { code: '000000' }), 'code', 'That didn\'t work. Check it and try again.', 'invalid_proof')

    const added = await browser.post('/user/authenticators/totp/confirm', { code: await codeFor(browser, secret) })

    expect(added.status).toBe(200)
    expect(added.body).toEqual({
      status: 'authenticator-added',
      message: expect.any(String),
      authenticator: { factor: 'totp', id: expect.any(String), name: 'Phone', createdAt: expect.stringMatching(RFC_3339), lastUsedAt: null },
      recoveryCodes: expect.any(Array),
    })
    expect(added.body.recoveryCodes).toHaveLength(8)

    // It's confirmed once.
    expectError(await browser.post('/user/authenticators/totp/confirm', { code: await codeFor(browser, secret) }), 'code', 'Setting this up took too long. Please start again.', 'expired')

    const types = (await securityLog(user)).map(event => event.type)

    expect(types).toContain('authenticator_added')
    expect(types).toContain('recovery_codes_generated')

    const next = new Browser()
    const answer = await next.post('/login', { email: user.email, password: user.password })

    expect(answer.status).toBe(202)
    expect((await next.get('/login/challenge')).body.props.factor).toBe('totp')
  })

  test('a name longer than 64 characters is refused when confirming', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const secret = (await browser.post('/user/authenticators/totp', { password: user.password })).body.enrollment.secret

    expectError(await browser.post('/user/authenticators/totp/confirm', { code: await codeFor(browser, secret), name: 'x'.repeat(65) }), 'name')
  })

  test('a factor that can\'t be added is a 404', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    for (const factor of ['password']) {
      expect((await browser.post(`/user/authenticators/${factor}`, { password: user.password })).status).toBe(404)
    }
  })

  test('a verification older than 15 minutes has to confirm first', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    browser.travel(16 * 60)

    const answer = await browser.post('/user/authenticators/totp', { password: user.password })

    expect(answer.status).toBe(423)
    expect(answer.body.page).toBe('confirm')
  })
})

// `text` is each contract app's own code factor: a step sent to an address
// of its own, as a text message to a number given when it's added would be.
// Its "number" is an email address, so the mail hook reads its codes.
describe('adding a step sent to an address of its own', () => {
  test('a password-only account gives its password for it, as for a first second factor', async () => {
    const user = await createUser()
    const number = `text-${crypto.randomUUID()}@texts.test`
    const browser = new Browser()
    await signInWithPassword(browser, user)

    // A copy of the session has the fresh verification but not the
    // password, and would choose where every sign in's code goes.
    expectError(await browser.post('/user/authenticators/text', { phone: number }), 'password', 'Enter your password to add this sign-in method.')
    expect(await codesTo(number, 0)).toEqual([])

    const begun = await browser.post('/user/authenticators/text', { phone: number, password: user.password })

    expect(begun.status).toBe(200)
    expect(begun.body.enrollment).toEqual({ length: 8, sent: true })

    const added = await browser.post('/user/authenticators/text/confirm', { code: await latestCodeTo(number) })

    expect(added.status).toBe(200)
    expect(added.body.authenticator).toMatchObject({ factor: 'text', name: 'Text message' })
    // A step, not a factor, so no recovery codes come with it.
    expect(added.body.recoveryCodes).toBeUndefined()

    // The owner added it with the password, so it's asked for at once.
    const next = new Browser()

    expect((await next.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await next.get('/login/challenge')).body.props.factor).toBe('text')
  })
})

describe('adding a passkey', () => {
  test('a passkey the browser makes is added, and signs in alone', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const begun = await browser.post('/user/authenticators/passkey', { password: user.password })

    expect(begun.status).toBe(200)

    const options = begun.body.enrollment.options

    // A copy: bun's toMatchObject puts its matchers in place of what they matched.
    expect(structuredClone(options)).toMatchObject({
      challenge: expect.stringMatching(/^[A-Za-z0-9_-]{43,}$/),
      rp: { id: new URL(process.env.KEYRING_CONTRACT_URL!).hostname },
      user: { id: expect.any(String), name: user.email },
      pubKeyCredParams: expect.arrayContaining([{ type: 'public-key', alg: -7 }]),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      attestation: 'none',
      excludeCredentials: [],
    })

    const passkey = await VirtualPasskey.create()
    const added = await browser.post('/user/authenticators/passkey/confirm', { credential: await passkey.attest(options), name: 'Laptop' })

    expect(added.status).toBe(200)
    expect(added.body.authenticator).toMatchObject({ factor: 'passkey', name: 'Laptop' })
    expect(added.body.recoveryCodes).toHaveLength(8)

    await signInWithPasskey(new Browser(), passkey)
  })

  // Each a key in a CBOR map twice, which every implementation refuses,
  // though a reader that keeps the last of a key would take it.
  const twice: Record<string, Parameters<VirtualPasskey['attest']>[2]> = {
    // The ES256 key's five labels (0xa5), then its algorithm (03, -7) again.
    'a label twice in its COSE key': { key: cose => new Uint8Array([0xa6, ...cose.slice(1), 0x03, 0x26]) },
    // The attestation object's three keys (0xa3), then "fmt": "none" again.
    'a key twice in its attestation object': {
      attestationObject: object => new Uint8Array([0xa4, ...object.slice(1), 0x63, ...new TextEncoder().encode('fmt'), 0x64, ...new TextEncoder().encode('none')]),
    },
  }

  for (const [what, change] of Object.entries(twice)) {
    test(`an answer with ${what} is refused`, async () => {
      const user = await createUser()
      const browser = new Browser()
      await signInWithPassword(browser, user)

      const options = (await browser.post('/user/authenticators/passkey', { password: user.password })).body.enrollment.options
      const passkey = await VirtualPasskey.create()

      expectError(await browser.post('/user/authenticators/passkey/confirm', { credential: await passkey.attest(options, undefined, change) }), 'credential', 'That didn\'t work. Check it and try again.')
    })
  }

  // CBOR nests 16 levels below the value it starts in at most, in every
  // implementation: the ES256 key's five labels (0xa5), then -5 (0x24)
  // holding arrays in arrays, with 0 in the innermost.
  const nested = (levels: number) => ({ key: (cose: Uint8Array) => new Uint8Array([0xa6, ...cose.slice(1), 0x24, ...Array(levels).fill(0x81), 0x00]) })

  test('a COSE key nested one level deeper than 16 is refused, and one 16 deep is added', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const begin = async () => (await browser.post('/user/authenticators/passkey', { password: user.password })).body.enrollment.options

    // 16 arrays: the 0 is 17 levels below the key's map.
    expectError(await browser.post('/user/authenticators/passkey/confirm', { credential: await (await VirtualPasskey.create()).attest(await begin(), undefined, nested(16)) }), 'credential', 'That didn\'t work. Check it and try again.')

    const added = await browser.post('/user/authenticators/passkey/confirm', { credential: await (await VirtualPasskey.create()).attest(await begin(), undefined, nested(15)), name: 'Laptop' })

    expect(added.status).toBe(200)
  })

  test('an answer from another origin is refused, and the options are spent', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    const options = (await browser.post('/user/authenticators/passkey', { password: user.password })).body.enrollment.options
    const passkey = await VirtualPasskey.create()

    expectError(await browser.post('/user/authenticators/passkey/confirm', { credential: await passkey.attest(options, 'https://elsewhere.test') }), 'credential', 'That didn\'t work. Check it and try again.')
    expectError(await browser.post('/user/authenticators/passkey/confirm', { credential: await passkey.attest(options) }), 'credential', 'Setting this up took too long. Please start again.', 'expired')
  })
})

describe('recovery codes', () => {
  test('a new set replaces the old one', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const old = await addRecoveryCodes(user)
    const browser = new Browser()
    await signInWithCode(browser, user, secret)

    const begun = await browser.post('/user/authenticators/recovery', {})

    expect(begun.status).toBe(200)
    expect(begun.body.enrollment.codes).toHaveLength(8)

    const confirmed = await browser.post('/user/authenticators/recovery/confirm', {})

    expect(confirmed.status).toBe(200)
    expect(confirmed.body.authenticator).toMatchObject({ factor: 'recovery', remaining: 8, replace: false })

    const next = new Browser()
    expect((await next.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    expect((await next.post('/login/challenge/recovery', { code: old[0] })).status).toBe(422)
    expect((await next.post('/login/challenge/recovery', { code: begun.body.enrollment.codes[0] })).status).toBe(200)
  })

  test('they back up another second factor', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expect((await browser.post('/user/authenticators/recovery', {})).status).toBe(200)
    expectError(await browser.post('/user/authenticators/recovery/confirm', {}), 'authenticator')
  })
})

describe('renaming and choosing the default', () => {
  test('an authenticator is renamed and made the default', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    await addRecoveryCodes(user)
    const id = await shownAfterPassword(user)
    const browser = new Browser()
    await signInWithCode(browser, user, secret)

    const renamed = await browser.patch(`/user/authenticators/${id}`, { name: 'Work phone', default: true })

    expect(renamed.status).toBe(200)
    expect(renamed.body).toEqual({
      status: 'authenticator-updated',
      message: expect.any(String),
      authenticator: { factor: 'totp', id, name: 'Work phone', createdAt: expect.stringMatching(RFC_3339), lastUsedAt: expect.stringMatching(RFC_3339) },
    })
  })

  test('recovery codes are never the default', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    await addRecoveryCodes(user)
    const browser = new Browser()
    await signInWithCode(browser, user, secret)

    const page = new Browser()
    expect((await page.post('/login', { email: user.email, password: user.password })).status).toBe(202)
    const codes = (await page.get('/login/challenge/recovery')).body.props.authenticator.id

    expectError(await browser.patch(`/user/authenticators/${codes}`, { default: true }), 'default', 'The default field is prohibited.')
  })

  test('a link to an identity provider is never the default', async () => {
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)
    const begun = await browser.post('/user/authenticators/sso', { provider: PROVIDER, password: user.password })
    expect(begun.status).toBe(200)
    const subject = `default-${crypto.randomUUID()}`
    const linked = await browser.get(signIn(begun.body.enrollment.url, { subject, email: `${subject}@idp.test` }))
    expect(linked.status).toBe(200)

    expectError(await browser.patch(`/user/authenticators/${linked.body.authenticator.id}`, { default: true }), 'default', 'The default field is prohibited.')
  })
})

describe('removing an authenticator', () => {
  test('the last second factor takes the password, and its recovery codes go with it', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    await addRecoveryCodes(user)
    const id = await shownAfterPassword(user)
    const browser = new Browser()
    await signInWithCode(browser, user, secret)

    expectError(await browser.delete(`/user/authenticators/${id}`, {}), 'password', 'Enter your password to remove your last second factor.')
    expectError(await browser.delete(`/user/authenticators/${id}`, { password: 'not the password' }), 'password', 'Enter your password to remove your last second factor.', 'invalid_proof')

    const removed = await browser.delete(`/user/authenticators/${id}`, { password: user.password })

    expect(removed.status).toBe(200)
    expect(removed.body).toEqual({ status: 'authenticator-removed', message: expect.any(String) })
    expect((await securityLog(user)).map(event => event.type)).toContain('authenticator_removed')

    // The password alone signs in now.
    await signInWithPassword(new Browser(), user)
  })

  test('wrong passwords to remove the last second factor are limited as the password is, a 429 that says so', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const id = await shownAfterPassword(user)
    const browser = new Browser()
    await signInWithCode(browser, user, secret)

    // Five a minute for the password, as at sign in.
    for (let attempt = 0; attempt < 5; attempt++) {
      expectError(await browser.delete(`/user/authenticators/${id}`, { password: 'not the password' }), 'password', undefined, 'invalid_proof')
    }

    const refused = await browser.delete(`/user/authenticators/${id}`, { password: user.password })

    expect(refused.status).toBe(429)
    expect(refused.body).toEqual({ message: expect.any(String), errors: { password: [expect.any(String)] }, reason: 'throttled' })
  })

  test('an unconfirmed one is the user\'s to rename and remove too', async () => {
    const user = await createUser()
    const id = await addEmailCode(user, { unconfirmed: true })
    const browser = new Browser()
    // Nothing unconfirmed is asked for: the password alone signs in.
    await signInWithPassword(browser, user)

    const renamed = await browser.patch(`/user/authenticators/${id}`, { name: 'Renamed' })

    expect(renamed.status).toBe(200)
    expect(renamed.body.authenticator).toMatchObject({ id, name: 'Renamed' })

    const removed = await browser.delete(`/user/authenticators/${id}`, {})

    expect(removed.status).toBe(200)
    expect(removed.body).toEqual({ status: 'authenticator-removed', message: expect.any(String) })
    expect((await securityLog(user)).map(event => event.type)).toContain('authenticator_removed')
    expect((await browser.delete(`/user/authenticators/${id}`, {})).status).toBe(404)
  })

  test('someone else\'s authenticator is a 404, and goes on record', async () => {
    const owner = await createUser()
    await addTotp(owner)
    const theirs = await shownAfterPassword(owner)
    const user = await createUser()
    const browser = new Browser()
    await signInWithPassword(browser, user)

    expect((await browser.patch(`/user/authenticators/${theirs}`, { name: 'Mine now' })).status).toBe(404)
    expect((await browser.delete(`/user/authenticators/${theirs}`, {})).status).toBe(404)
    expect((await securityLog(user)).filter(event => event.type === 'access_refused')).toHaveLength(2)
  })
})

describe('the freeze', () => {
  test('an established method can\'t be removed while a new one settles in, and the new one can', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user, ESTABLISHED)
    await addRecoveryCodes(user, ESTABLISHED)
    const id = await shownAfterPassword(user)
    const browser = new Browser()
    await signInWithCode(browser, user, secret)

    // A passkey added from this session, perhaps a stolen one.
    const options = (await browser.post('/user/authenticators/passkey', {})).body.enrollment.options
    const added = await browser.post('/user/authenticators/passkey/confirm', { credential: await (await VirtualPasskey.create()).attest(options) })

    expect(added.status).toBe(200)

    const refused = await browser.delete(`/user/authenticators/${id}`, { password: user.password })

    expectError(refused, 'authenticator')
    expect(refused.body.frozen).toEqual({ reason: 'new-authenticator', until: expect.stringMatching(RFC_3339), skip: [] })

    // Renaming it is refused too.
    expect((await browser.patch(`/user/authenticators/${id}`, { name: 'Not yours' })).body.frozen.reason).toBe('new-authenticator')

    // The new one can always go.
    expect((await browser.delete(`/user/authenticators/${added.body.authenticator.id}`, {})).status).toBe(200)
  })

  test('an established passkey proves one change', async () => {
    const user = await createUser()
    await addTotp(user, ESTABLISHED)
    const passkey = await VirtualPasskey.for(user, ESTABLISHED)
    const id = await shownAfterPassword(user)
    const browser = new Browser()
    await signInWithPasskey(browser, passkey)

    // A second app, added now: the account is frozen.
    const { answer } = await addApp(browser)
    expect(answer.status).toBe(200)

    const refused = await browser.delete(`/user/authenticators/${id}`, {})

    expect(refused.body.frozen).toMatchObject({ reason: 'new-authenticator', skip: ['passkey'] })

    // Options for another change don't prove this one.
    const other = (await browser.post('/user/authenticators/passkey/proof-options', { action: 'remove', target: answer.body.authenticator.id })).body.options

    expectError(await browser.delete(`/user/authenticators/${id}`, { proof: { factor: 'passkey', credential: await passkey.assert(other) } }), 'proof', 'That didn\'t prove it\'s you. Try again.')

    // A minute on: the form routes take six requests a minute.
    browser.travel(61)
    const options = await browser.post('/user/authenticators/passkey/proof-options', { action: 'remove', target: id })

    expect(options.status).toBe(200)
    expect(options.body.options.allowCredentials).toEqual([expect.objectContaining({ type: 'public-key', id: passkey.id })])

    const proof = { factor: 'passkey', credential: await passkey.assert(options.body.options) }

    expect((await browser.delete(`/user/authenticators/${id}`, { proof })).status).toBe(200)
  })

  test('a factor with nothing established can\'t give a proof', async () => {
    const user = await createUser()
    const { secret } = await addTotp(user)
    const browser = new Browser()
    await signInWithCode(browser, user, secret)

    expectError(await browser.post('/user/authenticators/passkey/proof-options', { action: 'replace', target: 'recovery' }), 'proof')
    expectError(await browser.post('/user/authenticators/passkey/proof-options', { action: 'rename', target: 'x' }), 'name')
  })
})
