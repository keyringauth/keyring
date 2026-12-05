import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { signedIn, signInWithPassword } from '../src/flows'
import { createUser, type User } from '../src/hooks'
import { ML_DSA_COSE, type MLDSA, VirtualPasskey } from '../src/passkey'

// Post-quantum passkeys: the contract app lists ML-DSA-44, ML-DSA-65 and
// ML-DSA-87 (FIPS 204) after its usual algorithms, so a browser is offered
// each, a key of each can be added, and it signs in alone with pure ML-DSA
// signatures over the authenticator data and the client data's hash.

const LEVELS: MLDSA[] = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']

/** Begin adding a passkey, signed in with the password: the creation options. */
async function creationOptions(browser: Browser, user: User): Promise<any> {
  await signInWithPassword(browser, user)

  const begun = await browser.post('/user/authenticators/passkey', { password: user.password })

  expect(begun.status).toBe(200)

  return begun.body.enrollment.options
}

/** A new user with an ML-DSA passkey added through an enrollment. */
async function withPasskey(level: MLDSA): Promise<VirtualPasskey> {
  const user = await createUser()
  const browser = new Browser()
  const options = await creationOptions(browser, user)
  const passkey = await VirtualPasskey.create(level)

  const added = await browser.post('/user/authenticators/passkey/confirm', { credential: await passkey.attest(options), name: level })

  expect(added.status).toBe(200)
  expect(added.body.authenticator).toMatchObject({ factor: 'passkey', name: level })

  return passkey
}

async function loginOptions(browser: Browser): Promise<{ challenge: string, rpId: string }> {
  const answer = await browser.get('/login/passkey/options')

  expect(answer.status).toBe(200)

  return answer.body.options
}

describe('ML-DSA passkeys', () => {
  test('a new passkey is offered every algorithm the app lists, in its order', async () => {
    const options = await creationOptions(new Browser(), await createUser())
    const offered = options.pubKeyCredParams.map((param: { type: string, alg: number }) => {
      expect(param.type).toBe('public-key')

      return param.alg
    })

    // ES256, EdDSA where the implementation can check it (the Rust crate
    // can't, so never offers it), then ML-DSA-44, -65 and -87.
    expect([
      [-7, -8, ...LEVELS.map(level => ML_DSA_COSE[level])],
      [-7, ...LEVELS.map(level => ML_DSA_COSE[level])],
    ]).toContainEqual(offered)
  })

  for (const level of LEVELS) {
    test(`an ${level} passkey is added, and signs in alone`, async () => {
      const passkey = await withPasskey(level)
      const browser = new Browser()

      const answer = await browser.post('/login/passkey', { credential: await passkey.assert(await loginOptions(browser)) })

      expect(answer.status).toBe(200)
      expect(answer.body).toEqual({ status: 'authenticated', redirect: expect.any(String), alerts: [] })
      expect(await signedIn(browser)).toBe(true)
    })
  }

  // The key as the virtual passkey writes it: a map of three (0xa3), kty 7
  // (01 07), then alg (03) and the rest. Each change below is one every
  // implementation refuses, though a CBOR reader that keeps the last of a
  // label, or reads a tagged value as its content, would take it.
  const changes: Record<string, (cose: Uint8Array) => Uint8Array> = {
    'with a label in it twice': cose => new Uint8Array([0xa4, ...cose.slice(1), 0x01, 0x07]),
    // Tag 6, which no one gives a meaning to.
    'with its key type tagged': cose => new Uint8Array([...cose.slice(0, 2), 0xc6, ...cose.slice(2)]),
    'with its algorithm tagged': cose => new Uint8Array([...cose.slice(0, 4), 0xc6, ...cose.slice(4)]),
  }

  for (const [what, change] of Object.entries(changes)) {
    test(`a key ${what} is refused with a 422 on "credential"`, async () => {
      const browser = new Browser()
      const options = await creationOptions(browser, await createUser())
      const passkey = await VirtualPasskey.create('ML-DSA-44')

      const refused = await browser.post('/user/authenticators/passkey/confirm', { credential: await passkey.attest(options, undefined, { key: change }), name: 'ML-DSA-44' })

      expect(refused.status).toBe(422)
      expect(refused.body.errors.credential).toEqual([expect.any(String)])
    })
  }

  test('a forged signature is refused with a 422 on "credential"', async () => {
    const passkey = await withPasskey('ML-DSA-65')
    const browser = new Browser()
    const credential = await passkey.assert(await loginOptions(browser))
    const signature = Buffer.from(credential.response.signature, 'base64url')

    // One bit of the signature changed, as a key without the private half
    // would have to guess it.
    signature[100] ^= 0x01
    credential.response.signature = signature.toString('base64url')

    const answer = await browser.post('/login/passkey', { credential })

    expect(answer.status).toBe(422)
    expect(answer.body).toEqual({ message: expect.any(String), errors: { credential: [expect.any(String)] }, reason: 'invalid_credentials' })
    expect(await signedIn(browser)).toBe(false)
  })
})
