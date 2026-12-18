import { afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { enroll, frozenChanges, makeDefault, proveWithKey, removeAuthenticator, renameAuthenticator } from '../src/enroll'
import { followSignInLink, requestSignInCode, signInWithCode } from '../src/email-sign-in'
import { KeyringRequestError } from '../src/http'
import { endOtherSessions, endSession, listSessions } from '../src/sessions'
import { impersonate, stopImpersonating } from '../src/impersonation'
import { configureRoutes, routes } from '../src/routes'
import { confirmWithProvider, linkProvider, signInWithProvider } from '../src/sso'
import { createCredential, fromBase64Url, getCredential, isAbort, supportsAutofill, supportsWebAuthn, toBase64Url } from '../src/webauthn'
import { standIn } from './browser'

// A browser without the JSON helpers (parse*FromJSON, toJSON), so the
// conversions Keyring does itself run. Each call to navigator.credentials
// is recorded and answered with a fake credential.
class FakeCredential {
  id = 'key-1'
  rawId = Uint8Array.from([1, 2, 3]).buffer
  type = 'public-key'
  authenticatorAttachment = 'platform'

  constructor(public response: Record<string, any>) {}

  getClientExtensionResults() {
    return {}
  }
}

const bytes = (...values: number[]) => Uint8Array.from(values).buffer

let calls: Array<{ method: string, options: any }> = []
let requests: Array<{ method: string, url: string, body: any }> = []
let answers: Array<{ status: number, body: any }> = []
let restore = () => {}

beforeEach(() => {
  calls = []
  requests = []
  answers = []

  restore = standIn({
    window: globalThis,
    PublicKeyCredential: FakeCredential,
    document: { cookie: 'XSRF-TOKEN=abc%3D' },
    navigator: {
      credentials: {
        create: async (options: any) => {
          calls.push({ method: 'create', options })

          return new FakeCredential({
            clientDataJSON: bytes(9),
            attestationObject: bytes(8),
            getTransports: () => ['internal'],
          })
        },
        get: async (options: any) => {
          calls.push({ method: 'get', options })

          return new FakeCredential({ clientDataJSON: bytes(9), authenticatorData: bytes(7), signature: bytes(6), userHandle: null })
        },
      },
    },
    fetch: async (url: string, init: any) => {
      requests.push({ method: init.method, url, body: init.body === undefined ? undefined : JSON.parse(init.body), headers: init.headers } as any)
      const { status, body } = answers.shift() ?? { status: 200, body: {} }

      return new Response(JSON.stringify(body), { status })
    },
  })
})

// Bun's own fetch and navigator come back, for whichever file runs next.
afterEach(() => restore())

describe('creating a credential', () => {
  test('turns the base64url fields into bytes, and the result back into json', async () => {
    const credential = await createCredential({
      challenge: toBase64Url(bytes(1, 2)),
      user: { id: toBase64Url(bytes(3)), name: 'taylor@example.com' },
      excludeCredentials: [{ type: 'public-key', id: toBase64Url(bytes(4)) }],
    })

    const { publicKey } = calls[0].options
    expect(new Uint8Array(publicKey.challenge)).toEqual(Uint8Array.from([1, 2]))
    expect(new Uint8Array(publicKey.user.id)).toEqual(Uint8Array.from([3]))
    expect(publicKey.user.name).toBe('taylor@example.com')
    expect(new Uint8Array(publicKey.excludeCredentials[0].id)).toEqual(Uint8Array.from([4]))

    expect(credential).toEqual({
      id: 'key-1',
      rawId: 'AQID',
      type: 'public-key',
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
      response: { clientDataJSON: 'CQ', attestationObject: 'CA', transports: ['internal'] },
    })
  })

  test('lets a browser with the json helpers read the options itself', async () => {
    const options = { challenge: 'AQI', user: { id: 'Aw', name: 'taylor@example.com' } }
    const parsed = { parsed: true }
    const parsing: unknown[] = []
    // On the shared class, since what the browser hands back must be one,
    // and taken off again whatever happens.
    ;(FakeCredential as any).parseCreationOptionsFromJSON = (json: unknown) => {
      parsing.push(json)

      return parsed
    }

    try {
      await createCredential(options)
    } finally {
      delete (FakeCredential as any).parseCreationOptionsFromJSON
    }

    expect(parsing).toEqual([options])
    expect(calls[0].options.publicKey).toBe(parsed)
  })

  test('says so when the browser has no webauthn', async () => {
    delete (globalThis as any).PublicKeyCredential

    await expect(createCredential({})).rejects.toThrow('does not support passkeys')
  })
})

describe('getting a credential', () => {
  test('sends allowed keys as bytes, and asks for autofill when told to', async () => {
    const credential = await getCredential(
      { challenge: toBase64Url(bytes(5)), allowCredentials: [{ type: 'public-key', id: toBase64Url(bytes(6)) }] },
      { autofill: true },
    )

    expect(calls[0].options.mediation).toBe('conditional')
    expect(new Uint8Array(calls[0].options.publicKey.allowCredentials[0].id)).toEqual(Uint8Array.from([6]))
    expect(credential.response).toEqual({ clientDataJSON: 'CQ', authenticatorData: 'Bw', signature: 'Bg', userHandle: null })
  })

  test('says so when the browser hands back no credential', async () => {
    ;(navigator.credentials as any).get = async () => null

    await expect(getCredential({ challenge: toBase64Url(bytes(5)) })).rejects.toThrow('No passkey or security key was used.')
  })

  test('asks in a modal by default', async () => {
    await getCredential({ challenge: toBase64Url(bytes(5)) })

    expect(calls[0].options.mediation).toBeUndefined()
    expect(calls[0].options.publicKey.allowCredentials).toEqual([])
  })
})

describe('enrolling', () => {
  test('runs the ceremony between beginning and confirming a passkey', async () => {
    answers.push(
      { status: 200, body: { factor: 'passkey', enrollment: { options: { challenge: toBase64Url(bytes(1)), rp: { id: 'example.com' }, user: { id: 'AQ' } } } } },
      { status: 200, body: { authenticator: { id: 'a1', name: 'MacBook' } } },
    )

    const result = await enroll('passkey', { name: 'MacBook' })

    expect(requests.map(request => `${request.method} ${request.url}`)).toEqual([
      'POST /user/authenticators/passkey',
      'POST /user/authenticators/passkey/confirm',
    ])
    expect(requests[1].body.name).toBe('MacBook')
    expect(requests[1].body.credential.id).toBe('key-1')
    expect((requests[0] as any).headers['X-XSRF-TOKEN']).toBe('abc=')
    expect(result.authenticator.id).toBe('a1')
  })

  test('confirms factors without a ceremony as they are', async () => {
    answers.push({ status: 200, body: { factor: 'recovery', enrollment: { codes: ['a', 'b'] } } }, { status: 200, body: { authenticator: { id: 'r1' } } })

    await enroll('recovery')

    expect(calls).toEqual([])
    expect(requests[1].body).toEqual({})
  })

  test('hands back the validation errors when removing fails', async () => {
    answers.push({ status: 422, body: { message: 'Enter your password', errors: { password: ['Enter your password'] } } })

    const error = await removeAuthenticator('a1').catch(error => error)

    expect(error).toBeInstanceOf(KeyringRequestError)
    expect(error.status).toBe(422)
    expect(error.errors.password).toEqual(['Enter your password'])
    expect(requests[0]).toMatchObject({ method: 'DELETE', url: '/user/authenticators/a1', body: undefined })
  })

  test('asks for the other sessions to end when removing, with or without the password', async () => {
    await removeAuthenticator('a1', undefined, { signOutOthers: true })
    await removeAuthenticator('a1', 'secret', { signOutOthers: false })
    await removeAuthenticator('a1', 'secret')

    expect(requests.map(request => request.body)).toEqual([
      { sign_out_others: true },
      { password: 'secret', sign_out_others: false },
      { password: 'secret' },
    ])
  })

  test('proves a frozen removal with a key and sends it again with the proof', async () => {
    answers.push(
      { status: 422, body: { message: 'Frozen', errors: { authenticator: ['Frozen'] }, frozen: { reason: 'new-authenticator', until: '2026-12-04T00:00:00+00:00', skip: ['passkey'] } } },
      { status: 200, body: { options: { challenge: 'AQID', rpId: 'localhost', allowCredentials: [{ id: 'BAU', type: 'public-key' }] } } },
      { status: 200, body: { status: 'authenticator-removed' } },
    )

    const error = await removeAuthenticator('a1').catch(error => error)
    const frozen = frozenChanges(error)

    expect(frozen?.skip).toEqual(['passkey'])

    const proof = await proveWithKey(frozen!.skip[0], { action: 'remove', target: 'a1' })
    await removeAuthenticator('a1', undefined, { proof })

    expect(requests.map(request => `${request.method} ${request.url}`)).toEqual([
      'DELETE /user/authenticators/a1',
      'POST /user/authenticators/passkey/proof-options',
      'DELETE /user/authenticators/a1',
    ])
    expect(requests[1].body).toEqual({ action: 'remove', target: 'a1' })
    expect(calls[0].options.publicKey.allowCredentials[0].id).toEqual(bytes(4, 5))
    expect(requests[2].body.proof.factor).toBe('passkey')
    expect(requests[2].body.proof.credential.id).toBe('key-1')
  })

  test('only finds a freeze in a refusal for one', async () => {
    answers.push({ status: 422, body: { message: 'Enter your password', errors: { password: ['Enter your password'] } } })

    expect(frozenChanges(await removeAuthenticator('a1').catch(error => error))).toBeNull()
    expect(frozenChanges(new Error('offline'))).toBeNull()
  })

  test('sends the proof for new recovery codes with the beginning only', async () => {
    answers.push({ status: 200, body: { factor: 'recovery', enrollment: { codes: ['a'] } } }, { status: 200, body: { authenticator: { id: 'r1' } } })

    await enroll('recovery', { proof: { factor: 'passkey', credential: { id: 'key-1' } } })

    expect(requests[0].body.proof.factor).toBe('passkey')
    expect(requests[1].body).toEqual({})
  })

  test('sends the password for a first second factor with the beginning only', async () => {
    answers.push({ status: 200, body: { factor: 'recovery', enrollment: { codes: ['a'] } } }, { status: 200, body: { authenticator: { id: 'r1' } } })

    await enroll('recovery', { password: 'secret', name: 'Codes' })

    expect(requests[0].body).toEqual({ password: 'secret', name: 'Codes' })
    expect(requests[1].body).toEqual({ name: 'Codes' })
  })

  test('asks for a rename\'s challenge with the name it gives', async () => {
    answers.push(
      { status: 200, body: { options: { challenge: 'AQID', rpId: 'localhost', allowCredentials: [{ id: 'BAU', type: 'public-key' }] } } },
      { status: 200, body: { authenticator: { id: 'a1', name: 'Laptop' } } },
    )

    const proof = await proveWithKey('passkey', { action: 'rename', target: 'a1', name: 'Laptop' })
    await renameAuthenticator('a1', 'Laptop', { proof })

    expect(requests[0].body).toEqual({ action: 'rename', target: 'a1', name: 'Laptop' })
    expect(requests[1].body.name).toBe('Laptop')
    expect(requests[1].body.proof.credential.id).toBe('key-1')
  })

  test('proves an email change or password removal with a key', async () => {
    answers.push(
      { status: 200, body: { options: { challenge: 'AQID', rpId: 'localhost', allowCredentials: [{ id: 'BAU', type: 'public-key' }] } } },
      { status: 200, body: { options: { challenge: 'AQID', rpId: 'localhost', allowCredentials: [{ id: 'BAU', type: 'public-key' }] } } },
    )

    const emailProof = await proveWithKey('passkey', { action: 'email', target: 'new@example.test' })
    const passwordProof = await proveWithKey('passkey', { action: 'remove', target: 'password' })

    expect(requests[0].body).toEqual({ action: 'email', target: 'new@example.test' })
    expect(requests[1].body).toEqual({ action: 'remove', target: 'password' })
    expect(emailProof).toMatchObject({ factor: 'passkey', credential: { id: 'key-1' } })
    expect(passwordProof).toMatchObject({ factor: 'passkey', credential: { id: 'key-1' } })
  })

  test('renames a frozen authenticator with a proof', async () => {
    answers.push({ status: 200, body: { authenticator: { id: 'a1', name: 'Laptop' } } })

    await renameAuthenticator('a1', 'Laptop', { proof: { factor: 'totp', authenticator: 'a2', code: '123456' } })

    expect(requests[0].body).toEqual({ name: 'Laptop', proof: { factor: 'totp', authenticator: 'a2', code: '123456' } })
  })

  test('renames an authenticator and makes one the default', async () => {
    answers.push({ status: 200, body: { authenticator: { id: 'a1', name: 'Work laptop' } } }, { status: 200, body: { authenticator: { id: 'a1', default: true } } })

    await renameAuthenticator('a1', 'Work laptop')
    await makeDefault('a1')

    expect(requests).toMatchObject([
      { method: 'PATCH', url: '/user/authenticators/a1', body: { name: 'Work laptop' } },
      { method: 'PATCH', url: '/user/authenticators/a1', body: { default: true } },
    ])
  })

  test('still throws with the status when the error page is not json', async () => {
    globalThis.fetch = (async () => new Response('<h1>Server Error</h1>', { status: 500 })) as any

    const error = await renameAuthenticator('a1', 'Work laptop').catch(error => error)

    expect(error).toBeInstanceOf(KeyringRequestError)
    expect(error.status).toBe(500)
    expect(error.message).toBe('Request failed')
    expect(error.errors).toEqual({})
  })

  test('asks for the other sessions to end when adding', async () => {
    answers.push({ status: 200, body: { factor: 'recovery', enrollment: { codes: ['a'] } } }, { status: 200, body: { authenticator: { id: 'r1' } } })

    await enroll('recovery', { sign_out_others: true })

    expect(requests[1]).toMatchObject({ method: 'POST', url: '/user/authenticators/recovery/confirm', body: { sign_out_others: true } })
  })
})

describe('sessions', () => {
  test('lists the sessions the server returns', async () => {
    const session = { id: '9f2c', name: 'Firefox on Windows', ip: '203.0.113.7', device: null, remembered: false, signedInAt: 'a', lastActiveAt: 'b', expiresAt: 'c', current: true, impersonated: true, impersonator: { name: 'Ada Admin' } }
    answers.push({ status: 200, body: { sessions: [session] } })

    expect(await listSessions()).toEqual([session])
    expect(requests[0]).toMatchObject({ method: 'GET', url: '/user/sessions', body: undefined })
  })

  test('ends one session by its handle, or all the others', async () => {
    answers.push({ status: 200, body: { status: 'session-revoked' } }, { status: 200, body: { status: 'sessions-revoked' } })

    expect(await endSession('9f2c')).toEqual({ status: 'session-revoked' })
    expect(await endOtherSessions()).toEqual({ status: 'sessions-revoked' })

    expect(requests.map(({ method, url }) => ({ method, url }))).toEqual([
      { method: 'DELETE', url: '/user/sessions/9f2c' },
      { method: 'DELETE', url: '/user/sessions' },
    ])
  })

  test('answers with nothing when the session ended was this one', async () => {
    answers.push({ status: 204, body: null })

    expect(await endSession('9f2c')).toEqual({})
  })

  test('throws on a session that is not the user\'s, or a stale verification', async () => {
    answers.push({ status: 404, body: { message: 'Not found' } }, { status: 423, body: { message: 'Confirm first', redirect: '/confirm' } })

    expect((await endSession('nope').catch(error => error)).status).toBe(404)
    expect((await endOtherSessions().catch(error => error)).data.redirect).toBe('/confirm')
  })
})

describe('impersonation', () => {
  test('starts by the user\'s id, and stops', async () => {
    answers.push({ status: 200, body: { status: 'impersonation-started', redirect: '/dashboard' } }, { status: 200, body: { status: 'impersonation-ended', redirect: '/dashboard' } })

    expect(await impersonate(42)).toEqual({ status: 'impersonation-started', redirect: '/dashboard' })
    expect(await stopImpersonating()).toEqual({ status: 'impersonation-ended', redirect: '/dashboard' })

    expect(requests.map(({ method, url }) => ({ method, url }))).toEqual([
      { method: 'POST', url: '/impersonate/42' },
      { method: 'DELETE', url: '/impersonate' },
    ])
  })

  test('stops as asked when the impersonation had already ended by itself, or been stopped', async () => {
    answers.push(
      { status: 409, body: { status: 'impersonation-ended', message: 'You\'re back in your own account.', redirect: '/admin' } },
      { status: 409, body: { status: 'not-impersonating', message: 'You\'re not signed in as someone else.', redirect: '/admin' } },
      { status: 401, body: { status: 'signed-out', redirect: '/login' } },
      { status: 409, body: { message: 'Something else' } },
    )

    expect(await stopImpersonating()).toEqual({ status: 'impersonation-ended', redirect: '/admin' })
    expect(await stopImpersonating()).toEqual({ status: 'not-impersonating', redirect: '/admin' })
    expect((await stopImpersonating().catch(error => error)).status).toBe(401)
    expect((await stopImpersonating().catch(error => error)).status).toBe(409)
  })

  test('throws when it\'s refused, or needs a fresh second factor', async () => {
    answers.push({ status: 403, body: { status: 'impersonation-refused', message: 'You can\'t sign in as that user.' } }, { status: 423, body: { message: 'Confirm first', redirect: '/confirm' } })

    const refused = await impersonate('7').catch(error => error)
    expect(refused.status).toBe(403)
    expect(refused.data.status).toBe('impersonation-refused')
    expect((await impersonate('7').catch(error => error)).data.redirect).toBe('/confirm')
  })
})

test('base64url decoding accepts what the server sends, and encoding handles large buffers', () => {
  expect(new Uint8Array(fromBase64Url('-_8'))).toEqual(Uint8Array.from([251, 255]))

  const large = new Uint8Array(150_000)
  for (let i = 0; i < large.length; i++) {
    large[i] = i & 0xFF
  }

  expect(new Uint8Array(fromBase64Url(toBase64Url(large.buffer)))).toEqual(large)
})

test('empty segments are refused so session and impersonation helpers cannot hit collection routes', () => {
  expect(() => endSession('')).toThrow(TypeError)
  expect(() => impersonate('')).toThrow(TypeError)
  expect(requests).toEqual([])
})

describe('single sign-on redirects', () => {
  test('only redirects to http or https URLs and preserves existing query parameters', async () => {
    const visited: string[] = []
    const originalSsoRedirect = routes.ssoRedirect
    const restoreLocation = standIn({ location: { origin: 'https://app.example.test', assign: (url: string) => visited.push(url) } })

    try {
      answers.push({ status: 200, body: { url: 'javascript:alert(1)' } })
      await expect(signInWithProvider('github')).rejects.toThrow(TypeError)

      answers.push({ status: 200, body: { url: 'data:text/html,hi' } })
      await expect(confirmWithProvider('auth-1')).rejects.toThrow(TypeError)

      answers.push({ status: 200, body: { enrollment: { url: 'javascript:alert(1)' } } })
      await expect(linkProvider('github')).rejects.toThrow(TypeError)

      answers.push({ status: 200, body: {} })
      await expect(linkProvider('github')).rejects.toThrow(TypeError)

      answers.push({ status: 200, body: { enrollment: { url: 'not a url' } } })
      await expect(linkProvider('github')).rejects.toThrow(TypeError)

      configureRoutes({ ssoRedirect: provider => `/auth/${provider}/redirect?prompt=select` })
      answers.push({ status: 200, body: { url: 'https://idp.example.test/authorize' } })
      await signInWithProvider('github', { remember: true })

      expect(requests.at(-1)?.url).toBe('/auth/github/redirect?prompt=select&remember=1')
      expect(visited).toEqual(['https://idp.example.test/authorize'])
    } finally {
      configureRoutes({ ssoRedirect: originalSsoRedirect })
      restoreLocation()
    }
  })
})

describe('signing in with an emailed code', () => {
  test('asks for a code for the address, then signs in with it', async () => {
    answers.push(
      { status: 200, body: { status: 'code-sent', message: 'We sent you a new code.' } },
      { status: 200, body: { status: 'authenticated', redirect: '/dashboard', alerts: [] } },
    )

    expect(await requestSignInCode('taylor@example.com')).toEqual({ status: 'code-sent', message: 'We sent you a new code.' })
    expect(await signInWithCode('12345678', { remember: true })).toEqual({ status: 'authenticated', redirect: '/dashboard', alerts: [] })

    expect(requests.map(({ method, url, body }) => ({ method, url, body }))).toEqual([
      { method: 'POST', url: '/login/email-code/send', body: { email: 'taylor@example.com' } },
      { method: 'POST', url: '/login/email-code', body: { code: '12345678', remember: true } },
    ])
  })

  test('asks under the username field the app names', async () => {
    answers.push({ status: 200, body: { status: 'code-sent', message: 'We sent you a new code.' } })

    await requestSignInCode('taylor@example.com', { field: 'login' })

    expect(requests[0]).toMatchObject({ method: 'POST', url: '/login/email-code/send', body: { login: 'taylor@example.com' } })
  })

  test('throws a wrong code as a refusal on "code"', async () => {
    answers.push({ status: 422, body: { message: 'These credentials do not match our records.', errors: { code: ['These credentials do not match our records.'] }, reason: 'invalid_credentials' } })

    const error = await signInWithCode('00000000').catch(error => error)

    expect(error).toBeInstanceOf(KeyringRequestError)
    expect(error.errors).toEqual({ code: ['These credentials do not match our records.'] })
    expect(error.reason).toBe('invalid_credentials')
  })

  test('presses the link page\'s button in the browser that asked', async () => {
    answers.push({ status: 200, body: { status: 'authenticated', redirect: '/dashboard', alerts: [] } })

    await followSignInLink({ code: '12345678', sameBrowser: true, url: '/login/challenge/email-code/link', expiresAt: '2026-12-05T10:00:00+00:00' })

    expect(requests[0]).toMatchObject({ method: 'POST', url: '/login/challenge/email-code/link', body: { code: '12345678' } })
  })

  test('posts nothing from another browser, or to anywhere but a path on this site, and rejects', async () => {
    await expect(followSignInLink({ code: null, sameBrowser: false, url: null, expiresAt: null })).rejects.toThrow(TypeError)

    for (const url of ['https://elsewhere.example/steal', '//elsewhere.example/steal', '/\\elsewhere.example', '/\t/elsewhere.example', '/\n/elsewhere.example', '/\r\n/elsewhere.example', '/x\u0000', '//[elsewhere']) {
      await expect(followSignInLink({ code: '12345678', sameBrowser: true, url, expiresAt: null })).rejects.toThrow(TypeError)
    }

    const restoreBase = standIn({
      location: { origin: 'https://app.example.test' },
      document: { cookie: 'XSRF-TOKEN=abc%3D', baseURI: 'https://cdn.example.test/assets/' },
    })

    try {
      await expect(followSignInLink({ code: '12345678', sameBrowser: true, url: '/login/challenge/email-code/link', expiresAt: null })).rejects.toThrow(TypeError)
    } finally {
      restoreBase()
    }

    expect(requests).toEqual([])
  })
})

describe('browser & password manager extension resilience', () => {
  test('supportsAutofill returns false when unavailable or rejecting', async () => {
    expect(await supportsAutofill()).toBe(false)

    ;(FakeCredential as any).isConditionalMediationAvailable = () => Promise.reject(new Error('blocked'))
    try {
      expect(await supportsAutofill()).toBe(false)
    } finally {
      delete (FakeCredential as any).isConditionalMediationAvailable
    }

    const restoreInsecure = standIn({ window: { isSecureContext: false, PublicKeyCredential: FakeCredential } })
    try {
      expect(supportsWebAuthn()).toBe(false)
    } finally {
      restoreInsecure()
    }
  })

  test('strips timeout for conditional autofill and omits mediation for modal prompts', async () => {
    await getCredential({ challenge: toBase64Url(bytes(1, 2)), timeout: 60000 }, { autofill: true })
    expect(calls[0].options.mediation).toBe('conditional')
    expect('timeout' in calls[0].options.publicKey).toBe(false)

    await getCredential({ challenge: toBase64Url(bytes(1, 2)), timeout: 60000 })
    expect('mediation' in calls[1].options).toBe(false)
    expect(calls[1].options.publicKey.timeout).toBe(60000)
  })

  test('serializes synthetic extension credentials even when toJSON or prototype getters throw Illegal invocation', async () => {
    const throwingProto = {
      get authenticatorAttachment() {
        throw new TypeError('Illegal invocation')
      },
      toJSON() {
        throw new TypeError('Illegal invocation')
      },
      getClientExtensionResults() {
        throw new TypeError('Illegal invocation')
      },
    }
    const throwingResponseProto = {
      getTransports() {
        throw new TypeError('Illegal invocation')
      },
    }

    // 1. Synthetic assertion with Object.create prototype throwing Illegal invocation
    // and Uint8Array slice views with non-zero byteOffset + attestationObject: undefined.
    const rawBuf = Uint8Array.from([99, 1, 2, 3, 99]).subarray(1, 4)
    const syntheticAssertion = Object.assign(Object.create(throwingProto), {
      id: 'ext-key-1',
      rawId: rawBuf,
      type: 'public-key',
      response: {
        clientDataJSON: Uint8Array.from([9]),
        authenticatorData: Uint8Array.from([7]),
        signature: Uint8Array.from([6]),
        userHandle: new ArrayBuffer(0),
        attestationObject: undefined,
      },
    })

    // 2. Synthetic registration whose getTransports throws Illegal invocation.
    const syntheticRegistration = Object.assign(Object.create(throwingProto), {
      id: 'ext-key-2',
      rawId: bytes(4, 5),
      type: 'public-key',
      response: Object.assign(Object.create(throwingResponseProto), {
        clientDataJSON: bytes(9),
        attestationObject: bytes(8),
      }),
    })

    const restoreNav = standIn({
      navigator: {
        credentials: {
          get: async () => syntheticAssertion,
          create: async (opts: any) => {
            calls.push({ method: 'create', options: opts })
            return syntheticRegistration
          },
        },
      },
    })

    try {
      const asserted = await getCredential({ challenge: 'AQI=' })
      expect(asserted).toEqual({
        id: 'ext-key-1',
        rawId: 'AQID',
        type: 'public-key',
        authenticatorAttachment: null,
        clientExtensionResults: {},
        response: {
          clientDataJSON: 'CQ',
          authenticatorData: 'Bw',
          signature: 'Bg',
          userHandle: null,
        },
      })
      expect('attestationObject' in asserted.response).toBe(false)

      const controller = new AbortController()
      const created = await createCredential({ challenge: 'AQI', user: { id: 'Aw', name: 'a@b.c' } }, { signal: controller.signal })
      expect(calls[0].options.signal).toBe(controller.signal)
      expect(created).toEqual({
        id: 'ext-key-2',
        rawId: 'BAU',
        type: 'public-key',
        authenticatorAttachment: null,
        clientExtensionResults: {},
        response: {
          clientDataJSON: 'CQ',
          attestationObject: 'CA',
          transports: [],
        },
      })
    } finally {
      restoreNav()
    }
  })

  test('isAbort recognizes cross-realm extension errors by name and fromBase64Url handles padding', () => {
    expect(isAbort(Object.assign(new Error('cancelled'), { name: 'NotAllowedError' }))).toBe(true)
    expect(isAbort({ name: 'AbortError' })).toBe(true)
    expect(isAbort(null)).toBe(false)
    expect(new Uint8Array(fromBase64Url(' AQI= '))).toEqual(Uint8Array.from([1, 2]))
  })
})
