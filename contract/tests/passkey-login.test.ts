import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { signedIn } from '../src/flows'
import { addTotp, createUser } from '../src/hooks'
import { VirtualPasskey } from '../src/passkey'

// Signing in with a passkey and nothing else: the browser asks for
// usernameless options, the key signs them, and the answer is posted back.

function expectRefused(answer: { status: number, body: any }) {
  expect(answer.status).toBe(422)
  expect(answer.body).toEqual({ message: expect.any(String), errors: { credential: [expect.any(String)] }, reason: 'invalid_credentials' })
}

async function options(browser: Browser): Promise<{ challenge: string, rpId: string }> {
  const answer = await browser.get('/login/passkey/options')

  expect(answer.status).toBe(200)

  return answer.body.options
}

describe('signing in with a passkey', () => {
  test('the options are a usernameless request that asks the key to verify the user', async () => {
    const answer = await new Browser().get('/login/passkey/options')

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({
      options: expect.objectContaining({
        challenge: expect.stringMatching(/^[A-Za-z0-9_-]{43,}$/),
        rpId: new URL(process.env.KEYRING_CONTRACT_URL!).hostname,
        allowCredentials: [],
        userVerification: 'required',
        timeout: expect.any(Number),
      }),
    })
  })

  test('a signed answer to the options signs in', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()

    const answer = await browser.post('/login/passkey', { credential: await passkey.assert(await options(browser)) })

    expect(answer.status).toBe(200)
    expect(answer.body).toEqual({ status: 'authenticated', redirect: expect.any(String), alerts: [] })
    expect(await signedIn(browser)).toBe(true)
  })

  test('a passkey that verified the user is enough for someone who also has a second factor', async () => {
    const user = await createUser()
    await addTotp(user)
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()

    const answer = await browser.post('/login/passkey', { credential: await passkey.assert(await options(browser)) })

    expect(answer.status).toBe(200)
    expect(answer.body.status).toBe('authenticated')
  })

  test('an answer sent again after signing out is refused with a 422 on "credential"', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()
    const credential = await passkey.assert(await options(browser))

    expect((await browser.post('/login/passkey', { credential })).status).toBe(200)
    expect((await browser.post('/logout')).status).toBe(204)

    expectRefused(await browser.post('/login/passkey', { credential }))
    expect(await signedIn(browser)).toBe(false)
  })

  test('a key nobody registered is refused the same way', async () => {
    const browser = new Browser()
    const stranger = await VirtualPasskey.create()

    expectRefused(await browser.post('/login/passkey', { credential: await stranger.assert(await options(browser)) }))
  })

  test('an answer made for another origin is refused', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()

    const answer = await browser.post('/login/passkey', { credential: await passkey.assert(await options(browser), 'https://evil.example') })

    expectRefused(answer)
    expect(await signedIn(browser)).toBe(false)
  })

  test('a failed answer spends the options: a right one to the same options is refused after it', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()
    const issued = await options(browser)

    expectRefused(await browser.post('/login/passkey', { credential: await passkey.assert(issued, 'https://evil.example') }))
    expectRefused(await browser.post('/login/passkey', { credential: await passkey.assert(issued) }))
    expect(await signedIn(browser)).toBe(false)
  })

  test('a sign counter that didn\'t go up is refused', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()

    expect((await browser.post('/login/passkey', { credential: await passkey.assert(await options(browser)) })).status).toBe(200)
    expect((await browser.post('/logout')).status).toBe(204)

    // The server has seen a counter of 1. This answer says 1 again, as a
    // cloned key would.
    passkey.counter = 0

    expectRefused(await browser.post('/login/passkey', { credential: await passkey.assert(await options(browser)) }))
    expect(await signedIn(browser)).toBe(false)
  })

  test('an answer when this browser never asked for options is refused', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const other = new Browser()
    const browser = new Browser()

    // Options issued to another browser's session, and none to this one.
    expectRefused(await browser.post('/login/passkey', { credential: await passkey.assert(await options(other)) }))
    expect(await signedIn(browser)).toBe(false)
  })

  test('another browser\'s options are refused even when this browser has options of its own', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const other = new Browser()
    const browser = new Browser()
    const theirs = await options(other)

    await options(browser)

    expectRefused(await browser.post('/login/passkey', { credential: await passkey.assert(theirs) }))
    expect(await signedIn(browser)).toBe(false)
  })

  test('multiple login tabs in one session keep their own challenges without clobbering each other', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()

    // Tab 1 and Tab 2 (or React StrictMode double-mount) both fetch options.
    const first = await options(browser)
    const second = await options(browser)

    // A failed answer to Tab 1's challenge spends only Tab 1's challenge;
    // Tab 2's challenge still signs in cleanly.
    expectRefused(await browser.post('/login/passkey', { credential: await passkey.assert(first, 'https://evil.example') }))
    expectRefused(await browser.post('/login/passkey', { credential: await passkey.assert(first) }))
    expect(await signedIn(browser)).toBe(false)

    const answer = await browser.post('/login/passkey', { credential: await passkey.assert(second) })
    expect(answer.status).toBe(200)
    expect(await signedIn(browser)).toBe(true)

    // Also verify answering the earlier challenge directly succeeds when valid.
    expect((await browser.post('/logout')).status).toBe(204)
    const earlier = await options(browser)
    await options(browser)
    const earlierAnswer = await browser.post('/login/passkey', { credential: await passkey.assert(earlier) })
    expect(earlierAnswer.status).toBe(200)
    expect(await signedIn(browser)).toBe(true)
  })

  test('a credential with padded binary fields and null clientExtensionResults signs in', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()
    const pad = (value: string) => value.padEnd(Math.ceil(value.length / 4) * 4, '=')

    const assertion = await passkey.assert(await options(browser))
    const padded = {
      ...assertion,
      rawId: pad(assertion.rawId),
      clientExtensionResults: null,
      response: {
        ...assertion.response,
        authenticatorData: pad(assertion.response.authenticatorData),
        signature: pad(assertion.response.signature),
      },
    }

    const answer = await browser.post('/login/passkey', { credential: padded })
    expect(answer.status).toBe(200)
    expect(await signedIn(browser)).toBe(true)
  })
})
