import { describe, expect, test } from 'bun:test'
import { Browser } from '../src/browser'
import { signedIn } from '../src/flows'
import { addTotp, createUser } from '../src/hooks'
import { VirtualPasskey } from '../src/passkey'

// Signing in with a passkey and nothing else: the browser asks for
// usernameless options, the key signs them, and the answer is posted back.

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

  test('an answer sent a second time is refused with a 422 on "credential"', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()
    const credential = await passkey.assert(await options(browser))

    expect((await browser.post('/login/passkey', { credential })).status).toBe(200)
    expect((await browser.post('/logout')).status).toBe(204)

    const again = await browser.post('/login/passkey', { credential })

    expect(again.status).toBe(422)
    expect(again.body).toEqual({ message: expect.any(String), errors: { credential: [expect.any(String)] } })
    expect(await signedIn(browser)).toBe(false)
  })

  test('a key nobody registered is refused the same way', async () => {
    const browser = new Browser()
    const stranger = await VirtualPasskey.create()

    const answer = await browser.post('/login/passkey', { credential: await stranger.assert(await options(browser)) })

    expect(answer.status).toBe(422)
    expect(answer.body).toEqual({ message: expect.any(String), errors: { credential: [expect.any(String)] } })
  })

  test('an answer made for another origin is refused', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const browser = new Browser()

    const answer = await browser.post('/login/passkey', { credential: await passkey.assert(await options(browser), 'https://evil.example') })

    expect(answer.status).toBe(422)
    expect(answer.body.errors).toHaveProperty('credential')
    expect(await signedIn(browser)).toBe(false)
  })

  test('an answer to options this browser never asked for is refused', async () => {
    const user = await createUser()
    const passkey = await VirtualPasskey.for(user)
    const other = new Browser()
    const browser = new Browser()

    // Options issued to another browser's session.
    const answer = await browser.post('/login/passkey', { credential: await passkey.assert(await options(other)) })

    expect(answer.status).toBe(422)
    expect(answer.body.errors).toHaveProperty('credential')
    expect(await signedIn(browser)).toBe(false)
  })
})
