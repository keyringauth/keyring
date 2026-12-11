import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { resolve } from 'node:path'
import { chromium, webkit, type Browser, type BrowserContext, type CDPSession, type Page } from 'playwright-core'

const baseUrl = process.env.KEYRING_CONTRACT_URL
if (!baseUrl) {
  throw new Error('KEYRING_CONTRACT_URL must be set (run via e2e/bin/run-e2e [go|rust|php]).')
}

let bundleCode = ''
let chromiumBrowser: Browser
let webkitBrowser: Browser | null = null

const harnessHtml = `<!doctype html>
<html>
  <head><meta charset="utf-8"><title>Keyring E2E</title></head>
  <body>
    <form id="login-form">
      <input id="email" name="email" type="email" autocomplete="username webauthn" />
      <input id="password" name="password" type="password" autocomplete="current-password" />
      <button id="passkey-btn" type="button">Sign in with a passkey</button>
    </form>
    <script type="module" src="/__e2e__/bundle.js"></script>
  </body>
</html>`

async function createUser(): Promise<{ id: number, email: string, password: string }> {
  const res = await fetch(`${baseUrl}/_keyring-test/users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
    body: JSON.stringify({}),
  })
  expect(res.status).toBe(201)

  return await res.json() as { id: number, email: string, password: string }
}

async function addNonWebAuthnFactors(email: string): Promise<void> {
  for (const path of ['/totp', '/email-code', '/recovery-codes']) {
    const res = await fetch(`${baseUrl}/_keyring-test${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify({ email }),
    })
    expect(res.status).toBe(201)
  }
}

async function attachHarnessRoutes(context: BrowserContext): Promise<void> {
  await context.route('**/__e2e__/app.html', route =>
    route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: harnessHtml }),
  )
  await context.route('**/__e2e__/bundle.js', route =>
    route.fulfill({ status: 200, contentType: 'application/javascript; charset=utf-8', body: bundleCode }),
  )
}

async function addPasskeyHook(email: string, credentialId: string, publicKey: JsonWebKey, addedDaysAgo = 10): Promise<string> {
  const res = await fetch(`${baseUrl}/_keyring-test/passkeys`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
    body: JSON.stringify({ email, credentialId, publicKey, addedDaysAgo }),
  })
  expect(res.status).toBe(201)

  return ((await res.json()) as { userHandle: string }).userHandle
}

async function addTotpHook(email: string, addedDaysAgo?: number): Promise<{ secret: string }> {
  const res = await fetch(`${baseUrl}/_keyring-test/totp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
    body: JSON.stringify({ email, ...(addedDaysAgo === undefined ? {} : { addedDaysAgo }) }),
  })
  expect(res.status).toBe(201)

  return await res.json() as { secret: string }
}

interface VirtualAuthOptions {
  cdp?: CDPSession
  transport?: 'usb' | 'nfc' | 'ble' | 'cable' | 'internal'
  hasResidentKey?: boolean
  hasUserVerification?: boolean
  isUserVerified?: boolean
  automaticPresenceSimulation?: boolean
}

async function attachVirtualAuthenticator(page: Page, options: VirtualAuthOptions = {}): Promise<{ cdp: CDPSession, authenticatorId: string }> {
  const cdp = options.cdp ?? await page.context().newCDPSession(page)
  if (!options.cdp) {
    await cdp.send('WebAuthn.enable')
  }
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: options.transport ?? 'internal',
      hasResidentKey: options.hasResidentKey ?? true,
      hasUserVerification: options.hasUserVerification ?? true,
      isUserVerified: options.isUserVerified ?? true,
      automaticPresenceSimulation: options.automaticPresenceSimulation ?? true,
    },
  })

  return { cdp, authenticatorId }
}

async function openHarness(context: BrowserContext): Promise<Page> {
  const page = await context.newPage()
  await page.goto(`${baseUrl}/__e2e__/app.html`, { waitUntil: 'domcontentloaded' })
  await page.waitForFunction(() => Boolean((window as any).__keyring))
  // Prime session + XSRF-TOKEN cookie as a real SPA/Inertia visit does.
  await page.evaluate(async () => {
    await (window as any).__keyring.json('GET', '/login')
  })

  return page
}

beforeAll(async () => {
  const built = await Bun.build({
    entrypoints: [resolve(import.meta.dir, '../src/browser-entry.ts')],
    target: 'browser',
    format: 'esm',
    minify: false,
  })
  if (!built.success) {
    throw new Error(built.logs.map(l => l.message).join('\n'))
  }
  bundleCode = await built.outputs[0].text()

  chromiumBrowser = await chromium.launch({ headless: true })
  webkitBrowser = await webkit.launch({ headless: true }).catch(() => null)
})

afterAll(async () => {
  await chromiumBrowser?.close()
  await webkitBrowser?.close()
})

describe('real-browser WebAuthn & extension E2E', () => {
  test('Chromium CDP: full passkey enrollment, explicit passkey sign-in, and password + 2FA passkey challenge', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    await attachVirtualAuthenticator(page)

    try {
      // 1. Sign in with password, then enroll a real CTAP2 resident passkey via @keyringjs/keyring.
      const enrolled = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        const login = await k.json('POST', '/login', { email, password })
        const result = await k.enroll('passkey', { name: 'MacBook Touch ID', password })
        await k.json('POST', '/logout')

        return { loginStatus: login.status, factor: result.authenticator.factor, name: result.authenticator.name }
      }, user)

      expect(enrolled).toEqual({ loginStatus: 'authenticated', factor: 'passkey', name: 'MacBook Touch ID' })

      // 2. Sign in with ONLY the passkey using headless passkeyLogin().signIn().
      const signedIn = await page.evaluate(async () => {
        const k = (window as any).__keyring
        const destinations: any[] = []
        const states: any[] = []

        await new Promise<void>((resolve, reject) => {
          const login = k.headless.passkeyLogin(
            {
              autofill: false,
              navigate: (to: any) => {
                destinations.push(to)
                resolve()
              },
            },
            (state: any) => {
              states.push(state)
              if (state.error) {
                reject(new Error(state.error))
              }
            },
          )
          void login.start().then(() => login.signIn())
        })

        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })
        await k.json('POST', '/logout')

        return { destinations, authenticated: sessions.status === 200 }
      })

      expect(signedIn.destinations[0]?.status).toBe('authenticated')
      expect(signedIn.authenticated).toBe(true)

      // 3. Sign in with password -> real 2FA passkey challenge via challengeFlow + keyPrompt.
      const twoFactor = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        const login = await k.json('POST', '/login', { email, password })
        if (login.status !== 'challenge') {
          return { loginStatus: login.status, finished: false }
        }

        const props = await k.headless.loadChallenge('login')
        const credential = await k.headless.keyCredential(props)
        const verified = await k.json('POST', k.routes.verify('login', props.factor), {
          credential,
          authenticator: props.authenticator.id,
        })
        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return { loginStatus: login.status, factor: props.factor, verifiedStatus: verified.status, authenticated: sessions.status === 200 }
      }, user)

      expect(twoFactor).toEqual({
        loginStatus: 'challenge',
        factor: 'passkey',
        verifiedStatus: 'authenticated',
        authenticated: true,
      })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: two open /login tabs in one session do not clobber each other\'s passkey challenge', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const tab1 = await openHarness(context)
    await attachVirtualAuthenticator(tab1)

    try {
      // Enroll passkey on tab1 and log out.
      await tab1.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        await k.enroll('passkey', { name: 'Shared Key', password })
        await k.json('POST', '/logout')
      }, user)

      // Open Tab 2 in the SAME browser context (shared session + XSRF cookie).
      const tab2 = await openHarness(context)

      // Tab 1 fetches login options FIRST, then Tab 2 fetches login options SECOND.
      const options1 = await tab1.evaluate(async () => (await (window as any).__keyring.json('GET', '/login/passkey/options')).options)
      const options2 = await tab2.evaluate(async () => (await (window as any).__keyring.json('GET', '/login/passkey/options')).options)
      expect(options1.challenge).not.toBe(options2.challenge)

      // Tab 1 signs in with its EARLIER challenge via real Chromium CDP WebAuthn.
      const result = await tab1.evaluate(async (opts) => {
        const k = (window as any).__keyring
        const credential = await k.getCredential(opts)
        const answer = await k.json('POST', '/login/passkey', { credential })
        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return { status: answer.status, authenticated: sessions.status === 200, credential }
      }, options1)

      expect(result.status).toBe('authenticated')
      expect(result.authenticated).toBe(true)

      // Replaying Tab 1's spent challenge after logout must fail with 422.
      const replayStatus = await tab1.evaluate(async (credential) => {
        const k = (window as any).__keyring
        await k.json('POST', '/logout')
        try {
          await k.json('POST', '/login/passkey', { credential })
          return 200
        } catch (err: any) {
          return err.status
        }
      }, result.credential)

      expect(replayStatus).toBe(422)
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: 1Password-style extension ignoring AbortSignal on conditional UI never stalls explicit sign-in or fires a ghost prompt', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    await attachVirtualAuthenticator(page)

    try {
      // Enroll passkey and log out before injecting the 1Password-like wrapper.
      await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        await k.enroll('passkey', { name: '1Password Key', password })
        await k.json('POST', '/logout')
      }, user)

      // Simulate 1Password's buggy conditional wrapper:
      // - Records every navigator.credentials.get() call
      // - On mediation === 'conditional', ignores AbortSignal and hangs until released later
      // - On modal calls, delegates to real Chromium CDP navigator.credentials.get()
      const outcome = await page.evaluate(async () => {
        const k = (window as any).__keyring
        const realGet = navigator.credentials.get.bind(navigator.credentials)
        const recorded: Array<{ mediation: unknown, hasTimeout: boolean }> = []
        let releaseConditional!: () => void
        const conditionalDone = new Promise<void>((resolve) => {
          releaseConditional = resolve
        })

        navigator.credentials.get = (async (options: any) => {
          recorded.push({
            mediation: options?.mediation,
            hasTimeout: options?.publicKey && 'timeout' in options.publicKey,
          })

          if (options?.mediation === 'conditional') {
            // Deliberately ignore options.signal, matching 1Password's bug.
            await conditionalDone
            throw new DOMException('Extension timed out', 'NotAllowedError')
          }

          return realGet(options)
        }) as any

        const destinations: any[] = []
        const login = k.headless.passkeyLogin(
          {
            autofill: true,
            navigate: (to: any) => destinations.push(to),
          },
          () => {},
        )

        await login.start()
        // Wait for conditional call to open.
        await new Promise(r => setTimeout(r, 50))

        const startedAt = performance.now()
        await login.signIn()
        // Wait for signIn POST to navigate.
        for (let i = 0; i < 40 && destinations.length === 0; i++) {
          await new Promise(r => setTimeout(r, 25))
        }
        const elapsedMs = performance.now() - startedAt
        const modalCountBeforeRelease = recorded.filter(r => r.mediation !== 'conditional').length

        // Now release the hanging 1Password conditional promise (simulating its 30s timeout)
        // and verify NO ghost modal prompt fires afterwards.
        releaseConditional()
        await new Promise(r => setTimeout(r, 150))
        const modalCountAfterRelease = recorded.filter(r => r.mediation !== 'conditional').length
        login.stop()

        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return {
          recorded,
          elapsedMs,
          modalCountBeforeRelease,
          modalCountAfterRelease,
          destinationStatus: destinations[0]?.status,
          authenticated: sessions.status === 200,
        }
      })

      // Conditional request stripped `timeout`!
      expect(outcome.recorded[0]).toEqual({ mediation: 'conditional', hasTimeout: false })
      // Modal request omitted `mediation` (undefined) and kept `timeout`!
      expect(outcome.recorded[1]).toEqual({ mediation: undefined, hasTimeout: true })
      // Explicit click proceeded promptly (~150ms grace window) instead of stalling!
      expect(outcome.elapsedMs).toBeLessThan(1500)
      expect(outcome.destinationStatus).toBe('authenticated')
      expect(outcome.authenticated).toBe(true)
      // Releasing the hanging conditional promise fired ZERO ghost modal prompts!
      expect(outcome.modalCountBeforeRelease).toBe(1)
      expect(outcome.modalCountAfterRelease).toBe(1)
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: 1Password-style synthetic credential throwing Illegal invocation on toJSON/getters still registers and signs in', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    await attachVirtualAuthenticator(page)

    try {
      const result = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        const realCreate = navigator.credentials.create.bind(navigator.credentials)
        const realGet = navigator.credentials.get.bind(navigator.credentials)

        // Wrap real Chromium CDP credentials in synthetic Object.create objects
        // whose prototype toJSON / getClientExtensionResults / authenticatorAttachment /
        // getTransports throw TypeError: Illegal invocation (exact 1Password failure mode).
        function wrapSynthetic(real: any) {
          const proto = {
            get authenticatorAttachment() { throw new TypeError('Illegal invocation') },
            toJSON() { throw new TypeError('Illegal invocation') },
            getClientExtensionResults() { throw new TypeError('Illegal invocation') },
          }
          const respProto = {
            getTransports() { throw new TypeError('Illegal invocation') },
          }
          const resp: Record<string, any> = {
            clientDataJSON: real.response.clientDataJSON,
          }
          if (real.response.attestationObject) {
            resp.attestationObject = real.response.attestationObject
          }
          if (real.response.signature) {
            resp.authenticatorData = real.response.authenticatorData
            resp.signature = real.response.signature
            resp.userHandle = real.response.userHandle
            resp.attestationObject = undefined
          }

          return Object.assign(Object.create(proto), {
            id: real.id,
            rawId: new Uint8Array(real.rawId),
            type: real.type,
            response: Object.assign(Object.create(respProto), resp),
          })
        }

        navigator.credentials.create = (async (opts: any) => wrapSynthetic(await realCreate(opts))) as any
        navigator.credentials.get = (async (opts: any) => wrapSynthetic(await realGet(opts))) as any

        await k.json('POST', '/login', { email, password })
        const enrolled = await k.enroll('passkey', { name: 'Synthetic Key', password })
        await k.json('POST', '/logout')

        const credential = await k.passkeyCredential('passkey')
        const answer = await k.json('POST', '/login/passkey', { credential })
        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return { enrolledName: enrolled.authenticator.name, loginStatus: answer.status, authenticated: sessions.status === 200 }
      }, user)

      expect(result).toEqual({
        enrolledName: 'Synthetic Key',
        loginStatus: 'authenticated',
        authenticated: true,
      })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: non-WebAuthn authenticators + Passkey coexist in real browser excludeCredentials without InvalidCharacterError', async () => {
    const user = await createUser()

    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    await attachVirtualAuthenticator(page)

    try {
      const first = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })

        return await k.enroll('passkey', { name: 'First Key', password })
      }, user)

      // Add non-WebAuthn authenticators (TOTP, email-code, recovery codes) while signed in.
      await addNonWebAuthnFactors(user.email)

      const outcome = await page.evaluate(async ({ password }) => {
        const k = (window as any).__keyring

        // Begin a second passkey enrollment; if step-up (423) is required, complete it
        // with the enrolled passkey (and password if asked) using real Chromium CDP WebAuthn.
        let begun: any
        try {
          begun = await k.beginEnrollment('passkey', { name: 'Duplicate Key', password })
        } catch (err: any) {
          if (err?.status !== 423) {
            throw err
          }

          for (let step = 0; step < 3; step++) {
            const props = await k.headless.loadChallenge('confirm')
            const answer = props.factor === 'password'
              ? await k.json('POST', k.routes.verify('confirm', 'password'), { password })
              : await (async () => {
                  const pk = props.factor === 'passkey'
                    ? props
                    : await k.headless.loadChallenge('confirm', 'passkey')
                  const credential = await k.headless.keyCredential(pk)

                  return await k.json('POST', k.routes.verify('confirm', 'passkey'), {
                    credential,
                    authenticator: pk.authenticator.id,
                  })
                })()

            if (answer.status !== 'challenge') {
              break
            }
          }

          begun = await k.beginEnrollment('passkey', { name: 'Duplicate Key', password })
        }

        // Second enrollment receives ONLY the first key's credential ID in excludeCredentials,
        // so Chromium's parseCreationOptionsFromJSON succeeds and rejects duplicating the same
        // key with InvalidStateError instead of crashing with InvalidCharacterError.
        const excludeCount = begun.enrollment.options.excludeCredentials?.length ?? 0

        let secondErrorName = ''
        try {
          await k.createCredential(begun.enrollment.options)
        } catch (err: any) {
          secondErrorName = err?.name ?? String(err)
        }

        return { excludeCount, secondErrorName }
      }, user)

      expect(first.authenticator.name).toBe('First Key')
      expect(outcome.excludeCount).toBe(1)
      expect(outcome.secondErrorName).toBe('InvalidStateError')
    } finally {
      await context.close()
    }
  })

  test('Chromium: pagehide aborts pending conditional UI and persisted pageshow re-arms autofill', async () => {
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)

    try {
      const outcome = await page.evaluate(async () => {
        const k = (window as any).__keyring
        const calls: Array<{ aborted: boolean, mediation: unknown }> = []

        navigator.credentials.get = ((options: any) => {
          const entry = { aborted: false, mediation: options?.mediation }
          calls.push(entry)

          return new Promise((_resolve, reject) => {
            options?.signal?.addEventListener('abort', () => {
              entry.aborted = true
              reject(new DOMException('Aborted', 'AbortError'))
            }, { once: true })
          })
        }) as any

        const login = k.headless.passkeyLogin({ autofill: true, navigate: () => {} }, () => {})
        await login.start()
        for (let i = 0; i < 40 && calls.length < 1; i++) {
          await new Promise(r => setTimeout(r, 25))
        }

        window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }))
        await new Promise(r => setTimeout(r, 50))
        const firstAbortedOnHide = calls[0]?.aborted ?? false

        window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))
        for (let i = 0; i < 40 && calls.length < 2; i++) {
          await new Promise(r => setTimeout(r, 25))
        }

        login.stop()
        await new Promise(r => setTimeout(r, 50))

        return {
          callCount: calls.length,
          firstAbortedOnHide,
          secondAbortedOnStop: calls[1]?.aborted ?? false,
          mediations: calls.map(c => c.mediation),
        }
      })

      expect(outcome).toEqual({
        callCount: 2,
        firstAbortedOnHide: true,
        secondAbortedOnStop: true,
        mediations: ['conditional', 'conditional'],
      })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: two distinct virtual authenticators (internal + USB) enroll and complete 2FA independently', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    const { cdp, authenticatorId: internalAuth } = await attachVirtualAuthenticator(page, {
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    })

    try {
      // 1. Sign in with password and enroll a resident internal passkey.
      await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        await k.enroll('passkey', { name: 'Touch ID', password })
      }, user)

      // 2. Disable internal authenticator and attach a second USB virtual authenticator to enroll a second passkey.
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: internalAuth, enabled: false })
      const { authenticatorId: usbAuth } = await attachVirtualAuthenticator(page, {
        cdp,
        transport: 'usb',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      })

      await page.evaluate(async ({ password }) => {
        const k = (window as any).__keyring
        await k.enroll('passkey', { name: 'YubiKey 5', password })
        await k.json('POST', '/logout')
      }, user)

      // 3. Sign in with password -> 2FA challenge offers BOTH enrolled keys in allowCredentials ->
      //    complete 2FA with the second (USB) authenticator while internal authenticator is inactive!
      const result = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        const login = await k.json('POST', '/login', { email, password })
        const props = await k.headless.loadChallenge('login')
        const allowCount = props.challenge?.options?.allowCredentials?.length ?? 0

        const credential = await k.headless.keyCredential(props)
        const verified = await k.json('POST', k.routes.verify('login', 'passkey'), {
          credential,
          authenticator: props.authenticator.id,
        })
        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return {
          loginStatus: login.status,
          factor: props.factor,
          allowCount,
          verifiedStatus: verified.status,
          authenticated: sessions.status === 200,
        }
      }, user)

      expect(result).toEqual({
        loginStatus: 'challenge',
        factor: 'passkey',
        allowCount: 2,
        verifiedStatus: 'authenticated',
        authenticated: true,
      })

      await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: usbAuth })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: user verification failure (isUserVerified: false) is rejected cleanly and retry succeeds once verified', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page, {
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    })

    try {
      await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        await k.enroll('passkey', { name: 'Biometric Key', password })
        await k.json('POST', '/logout')
      }, user)

      // Simulate Touch ID / Face ID failing user verification.
      await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false })

      const failedAttempt = await page.evaluate(async () => {
        const k = (window as any).__keyring
        let threw = ''
        try {
          const credential = await k.passkeyCredential('passkey')
          await k.json('POST', '/login/passkey', { credential })
        } catch (err: any) {
          threw = err?.name ?? String(err)
        }
        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return { threw, authenticated: sessions.status === 200 }
      })

      expect(failedAttempt.threw).not.toBe('')
      expect(failedAttempt.authenticated).toBe(false)

      // Now user succeeds Touch ID verification -> retry on the exact same page works!
      await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true })

      const retried = await page.evaluate(async () => {
        const k = (window as any).__keyring
        const credential = await k.passkeyCredential('passkey')
        const answer = await k.json('POST', '/login/passkey', { credential })
        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return { status: answer.status, authenticated: sessions.status === 200 }
      })

      expect(retried).toEqual({ status: 'authenticated', authenticated: true })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: dismissed/cancelled passkey prompt leaves no error, does not re-offer autofill, and the button works again', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page, { automaticPresenceSimulation: true })

    try {
      await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        await k.enroll('passkey', { name: 'Cancel Key', password })
        await k.json('POST', '/logout')
      }, user)

      // Every usernameless options fetch: one for autofill on start, one per click. Autofill
      // offered again after the cancelled click would fetch a fourth during the wait below.
      let optionsRequests = 0
      page.on('request', (request) => {
        if (request.method() === 'GET' && new URL(request.url()).pathname === '/login/passkey/options') {
          optionsRequests++
        }
      })

      // Disable automatic presence on the first explicit attempt by rejecting once with NotAllowedError
      // (simulating user pressing Escape on the OS passkey sheet), then delegate to real CDP on retry.
      const outcome = await page.evaluate(async () => {
        const k = (window as any).__keyring
        const realGet = navigator.credentials.get.bind(navigator.credentials)
        let modalAttempts = 0
        let conditionalAttempts = 0

        navigator.credentials.get = (async (opts: any) => {
          if (opts?.mediation === 'conditional') {
            conditionalAttempts++

            return new Promise((_resolve, reject) => {
              opts?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true })
            })
          }

          modalAttempts++
          if (modalAttempts === 1) {
            throw new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError')
          }

          return realGet(opts)
        }) as any

        const states: Array<{ processing: boolean, error: string | null }> = []
        const destinations: any[] = []
        const login = k.headless.passkeyLogin(
          {
            autofill: true,
            navigate: (to: any) => destinations.push(to),
          },
          (s: any) => states.push({ processing: s.processing, error: s.error }),
        )

        await login.start()
        for (let i = 0; i < 40 && conditionalAttempts < 1; i++) {
          await new Promise(r => setTimeout(r, 20))
        }

        // First click: user dismisses the prompt. Autofill isn't offered again
        // after the button (as in Laravel's passkeys package). Wait before the
        // second click: clicking at once would abort an autofill wrongly
        // offered again while it still waited for the lock, before it fetched
        // options, and the count below couldn't see it.
        await login.signIn()
        await new Promise(r => setTimeout(r, 300))
        const afterCancel = {
          lastState: states[states.length - 1],
          conditionalAttempts,
          destinationsCount: destinations.length,
        }

        // Second click: user completes the real CDP passkey prompt.
        await login.signIn()
        for (let i = 0; i < 40 && destinations.length === 0; i++) {
          await new Promise(r => setTimeout(r, 20))
        }
        login.stop()

        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return {
          afterCancel,
          modalAttempts,
          conditionalAttempts,
          destinationStatus: destinations[0]?.status,
          authenticated: sessions.status === 200,
        }
      })

      expect(outcome.afterCancel.lastState).toEqual({ processing: false, error: null })
      expect(outcome.afterCancel.conditionalAttempts).toBe(1)
      expect(outcome.afterCancel.destinationsCount).toBe(0)
      expect(outcome.modalAttempts).toBe(2)
      // Still only the first autofill request by the end of both clicks, and no options fetched for
      // another during the wait after the cancelled click.
      expect(outcome.conditionalAttempts).toBe(1)
      expect(optionsRequests).toBe(3)
      expect(outcome.destinationStatus).toBe('authenticated')
      expect(outcome.authenticated).toBe(true)
      // Touch cdp/authenticatorId to confirm it stayed healthy.
      const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId })
      expect(credentials.length).toBe(1)
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: cloned key sign-count regression is rejected with 422', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page, { automaticPresenceSimulation: true })

    try {
      // Enroll and sign in twice so the authenticator's signCount advances above 0.
      await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        await k.enroll('passkey', { name: 'Counting Key', password })
        await k.json('POST', '/logout')

        for (let i = 0; i < 2; i++) {
          const credential = await k.passkeyCredential('passkey')
          const ans = await k.json('POST', '/login/passkey', { credential })
          if (ans.status !== 'authenticated') {
            throw new Error(`Expected authenticated, got ${ans.status}`)
          }
          await k.json('POST', '/logout')
        }
      }, user)

      // Inspect the virtual credential and replace it with the SAME key material but regressed signCount = 0.
      const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId })
      expect(credentials.length).toBe(1)
      const cred = credentials[0]!
      expect(cred.signCount).toBeGreaterThanOrEqual(2)

      await cdp.send('WebAuthn.removeCredential', { authenticatorId, credentialId: cred.credentialId })
      await cdp.send('WebAuthn.addCredential', {
        authenticatorId,
        credential: {
          credentialId: cred.credentialId,
          isResidentCredential: cred.isResidentCredential,
          rpId: cred.rpId,
          privateKey: cred.privateKey,
          userHandle: cred.userHandle,
          signCount: 0,
        },
      })

      // Attempting to sign in with the rolled-back counter (1 <= stored 2) MUST be rejected with 422.
      const cloned = await page.evaluate(async () => {
        const k = (window as any).__keyring
        const credential = await k.passkeyCredential('passkey')
        let status = 200
        try {
          await k.json('POST', '/login/passkey', { credential })
        } catch (err: any) {
          status = err?.status ?? -1
        }
        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return { status, authenticated: sessions.status === 200 }
      })

      expect(cloned).toEqual({ status: 422, authenticated: false })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: freeze-skip proof-options + proveWithKey() renames an authenticator while account is frozen', async () => {
    const user = await createUser()

    // Create a real P-256 keypair, register it as an established passkey (10 days old) via hook,
    // and inject the exact private key into Chromium's virtual authenticator via CDP.
    const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
    const jwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey)
    const pkcs8 = Buffer.from(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey)).toString('base64')
    const rawCredId = crypto.getRandomValues(new Uint8Array(32))
    const credIdB64Url = Buffer.from(rawCredId).toString('base64url')
    const credIdB64 = Buffer.from(rawCredId).toString('base64')

    const userHandleB64Url = await addPasskeyHook(user.email, credIdB64Url, jwk, 10)
    const userHandleB64 = Buffer.from(userHandleB64Url, 'base64url').toString('base64')

    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page, { automaticPresenceSimulation: true })

    try {
      await cdp.send('WebAuthn.addCredential', {
        authenticatorId,
        credential: {
          credentialId: credIdB64,
          isResidentCredential: true,
          rpId: 'localhost',
          privateKey: pkcs8,
          userHandle: userHandleB64,
          signCount: 1,
        },
      })

      // Sign in with password -> 2FA challenge gives us the established passkey's ID, complete 2FA with passkey!
      const passkeyId = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        const props = await k.headless.loadChallenge('login', 'passkey')
        const credential = await k.headless.keyCredential(props)
        const verified = await k.json('POST', k.routes.verify('login', 'passkey'), {
          credential,
          authenticator: props.authenticator.id,
        })
        if (verified.status !== 'authenticated') {
          throw new Error(`Expected authenticated, got ${verified.status}`)
        }

        return props.authenticator.id as string
      }, user)

      // Add a brand-new TOTP authenticator (0 days old) so the account enters the 24h freeze window!
      await addTotpHook(user.email)

      // Verify rename is frozen (423), then use proveWithKey() (real Chromium CDP proof-options + assertion)
      // to bypass the freeze and rename the passkey!
      const outcome = await page.evaluate(async (id) => {
        const k = (window as any).__keyring

        // Plain rename must be blocked by the freeze (422 with frozen payload).
        let frozenStatus = 0
        let freezeDetected = false
        try {
          await k.renameAuthenticator(id, 'Unfrozen Name')
        } catch (err: any) {
          frozenStatus = err?.status ?? 0
          freezeDetected = Boolean(k.frozenChanges(err))
        }

        // Now prove ownership with the established passkey via proof-options + real CDP WebAuthn!
        const proof = await k.proveWithKey('passkey', {
          action: 'rename',
          target: id,
          name: 'Unfrozen Name',
        })
        const renamed = await k.renameAuthenticator(id, 'Unfrozen Name', { proof })

        return {
          frozenStatus,
          freezeDetected,
          newName: renamed.authenticator.name,
        }
      }, passkeyId)

      expect(outcome).toEqual({
        frozenStatus: 422,
        freezeDetected: true,
        newName: 'Unfrozen Name',
      })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: rapid multi-click signIn() deduplicates cleanly and password submit while autofill is armed leaves no stray passkey POST', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page, { automaticPresenceSimulation: true })

    try {
      await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        await k.enroll('passkey', { name: 'Rapid Key', password })
        await k.json('POST', '/logout')
      }, user)

      // 1. Rapid 3x click on signIn() while prompt is temporarily delayed -> settles cleanly with 1 POST.
      const rapid = await page.evaluate(async () => {
        const k = (window as any).__keyring
        const realFetch = window.fetch.bind(window)
        let passkeyPosts = 0
        window.fetch = (async (input: any, init?: any) => {
          const url = typeof input === 'string' ? input : input?.url ?? ''
          if (url.includes('/login/passkey') && !url.includes('/options')) {
            passkeyPosts++
          }

          return realFetch(input, init)
        }) as any

        const destinations: any[] = []
        const errors: any[] = []
        const login = k.headless.passkeyLogin(
          {
            autofill: false,
            navigate: (to: any) => destinations.push(to),
          },
          (s: any) => {
            if (s.error) {
              errors.push(s.error)
            }
          },
        )
        await login.start()

        // Fire 3 rapid clicks without awaiting between them.
        await Promise.all([login.signIn(), login.signIn(), login.signIn()])
        for (let i = 0; i < 40 && destinations.length === 0; i++) {
          await new Promise(r => setTimeout(r, 25))
        }
        login.stop()
        window.fetch = realFetch

        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })
        await k.json('POST', '/logout')

        return {
          passkeyPosts,
          destinationsCount: destinations.length,
          status: destinations[0]?.status,
          errors,
          authenticated: sessions.status === 200,
        }
      })

      expect(rapid).toEqual({
        passkeyPosts: 1,
        destinationsCount: 1,
        status: 'authenticated',
        errors: [],
        authenticated: true,
      })

      // 2. Password submit while conditional autofill is armed -> stop() prevents any stray passkey POST.
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false })
      const pwdWhileAutofill = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        const realFetch = window.fetch.bind(window)
        let passkeyPosts = 0
        window.fetch = (async (input: any, init?: any) => {
          const url = typeof input === 'string' ? input : input?.url ?? ''
          if (url.includes('/login/passkey') && !url.includes('/options')) {
            passkeyPosts++
          }

          return realFetch(input, init)
        }) as any

        const login = k.headless.passkeyLogin({ autofill: true, navigate: () => {} }, () => {})
        await login.start()
        await new Promise(r => setTimeout(r, 50))

        // User submits password instead of passkey -> transitions to 2FA challenge -> login page unmounts (stop).
        const pwd = await k.json('POST', '/login', { email, password })
        login.stop()
        await new Promise(r => setTimeout(r, 100))
        window.fetch = realFetch

        return { pwdStatus: pwd.status, passkeyPosts }
      }, user)

      expect(pwdWhileAutofill).toEqual({ pwdStatus: 'challenge', passkeyPosts: 0 })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: standard padded base64 fields and clientExtensionResults: null work on registration and login', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    await attachVirtualAuthenticator(page, { automaticPresenceSimulation: true })

    try {
      const outcome = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        const toStdBase64 = (b64url: string) => {
          const std = b64url.replace(/-/g, '+').replace(/_/g, '/')
          const pad = std.length % 4 === 0 ? '' : '='.repeat(4 - (std.length % 4))

          return std + pad
        }
        const toPaddedUrl = (b64url: string) => {
          const pad = b64url.length % 4 === 0 ? '' : '='.repeat(4 - (b64url.length % 4))

          return b64url + pad
        }

        await k.json('POST', '/login', { email, password })

        // Begin real enrollment, get real CDP attestation, mutate binary fields to padded standard base64 + null extensions.
        const begun = await k.beginEnrollment('passkey', { name: 'Padded Key', password })
        const rawReg = await k.createCredential(begun.enrollment.options)
        const mutatedReg = {
          ...rawReg,
          rawId: toStdBase64(rawReg.rawId),
          clientExtensionResults: null,
          response: {
            ...rawReg.response,
            attestationObject: toStdBase64(rawReg.response.attestationObject),
          },
        }
        const confirmed = await k.json('POST', k.routes.confirmEnrollment('passkey'), {
          credential: mutatedReg,
          name: 'Padded Key',
        })
        await k.json('POST', '/logout')

        // Now get real CDP assertion and mutate rawId (standard padded base64), assertion binary fields (padded base64url), + null extensions.
        const rawAssert = await k.passkeyCredential('passkey')
        const mutatedAssert = {
          ...rawAssert,
          rawId: toStdBase64(rawAssert.rawId),
          clientExtensionResults: null,
          response: {
            ...rawAssert.response,
            authenticatorData: toPaddedUrl(rawAssert.response.authenticatorData),
            signature: toPaddedUrl(rawAssert.response.signature),
            ...(rawAssert.response.userHandle ? { userHandle: toPaddedUrl(rawAssert.response.userHandle) } : {}),
          },
        }
        const answer = await k.json('POST', '/login/passkey', { credential: mutatedAssert })
        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return {
          enrolledName: confirmed.authenticator.name,
          loginStatus: answer.status,
          authenticated: sessions.status === 200,
        }
      }, user)

      expect(outcome).toEqual({
        enrolledName: 'Padded Key',
        loginStatus: 'authenticated',
        authenticated: true,
      })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: 2FA challengeFlow aborts pending WebAuthn prompt when switching to TOTP and recovers on switch back', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page, { automaticPresenceSimulation: true })

    try {
      await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        await k.enroll('passkey', { name: 'Switch Key', password })
        await k.json('POST', '/logout')
      }, user)

      await addTotpHook(user.email)

      // Disable presence initially so the first passkey prompt stays open while we switch to TOTP!
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false })

      const switchResult = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        const realGet = navigator.credentials.get.bind(navigator.credentials)
        let abortedCount = 0
        let callIndex = 0

        navigator.credentials.get = ((opts: any) => {
          callIndex++
          if (callIndex === 1) {
            return new Promise((_resolve, reject) => {
              opts?.signal?.addEventListener('abort', () => {
                abortedCount++
                reject(new DOMException('Aborted on switch', 'AbortError'))
              }, { once: true })
            })
          }

          return realGet(opts)
        }) as any

        await k.json('POST', '/login', { email, password })

        let latestState: any = null
        const destinations: any[] = []
        const form = {
          data: { password: '', code: '', credential: null, authenticator: null, trust: false } as Record<string, any>,
          errors: {} as Record<string, string>,
          processing: false,
          setData: (key: string, value: any) => {
            form.data[key] = value
          },
          setErrors: (errs: Record<string, string>) => {
            form.errors = { ...errs }
          },
          clearErrors: (...keys: string[]) => {
            if (keys.length === 0) {
              form.errors = {}
            } else {
              for (const k of keys) {
                delete form.errors[k]
              }
            }
          },
          setProcessing: (value: boolean) => {
            form.processing = value
          },
          reset: (...keys: string[]) => {
            for (const k of keys) {
              form.data[k] = k === 'trust' ? false : ''
            }
          },
        }
        const flow = k.headless.challengeFlow(
          'login',
          { navigate: (to: any) => destinations.push(to) },
          () => form,
          (s: any) => {
            latestState = s
          },
        )
        await flow.start()

        // Ensure we start on passkey (switch if TOTP was default).
        if (latestState.props.factor !== 'passkey') {
          const pkAlt = latestState.props.alternatives.find((a: any) => a.factor === 'passkey')
          await flow.switchTo(pkAlt)
        }

        // Kick off passkey prompt (stays hanging until aborted).
        const firstPrompt = flow.verifyKey()
        await new Promise(r => setTimeout(r, 30))

        // Switch mid-prompt to TOTP -> must abort the pending WebAuthn prompt!
        const totpAlt = latestState.props.alternatives.find((a: any) => a.factor === 'totp')
        await flow.switchTo(totpAlt)
        await firstPrompt
        const factorAfterSwitch = latestState.props.factor

        // Switch back to passkey and complete with real CDP!
        const pkBack = latestState.props.alternatives.find((a: any) => a.factor === 'passkey')
        await flow.switchTo(pkBack)

        return {
          abortedCount,
          factorAfterSwitch,
          factorAfterBack: latestState.props.factor,
          flowRef: Boolean(flow),
        }
      }, user)

      expect(switchResult.abortedCount).toBe(1)
      expect(switchResult.factorAfterSwitch).toBe('totp')
      expect(switchResult.factorAfterBack).toBe('passkey')

      // Re-enable presence and finish the active 2FA challenge with real Chromium CDP!
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: true })
      const finished = await page.evaluate(async () => {
        const k = (window as any).__keyring
        const props = await k.headless.loadChallenge('login', 'passkey')
        const credential = await k.headless.keyCredential(props)
        const verified = await k.json('POST', k.routes.verify('login', 'passkey'), {
          credential,
          authenticator: props.authenticator.id,
        })
        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return { verifiedStatus: verified.status, authenticated: sessions.status === 200 }
      })

      expect(finished).toEqual({ verifiedStatus: 'authenticated', authenticated: true })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: 6-tab challenge eviction and cross-session challenge isolation', async () => {
    const user = await createUser()
    const contextA = await chromiumBrowser.newContext()
    const contextB = await chromiumBrowser.newContext()
    await attachHarnessRoutes(contextA)
    await attachHarnessRoutes(contextB)
    const pageA = await openHarness(contextA)
    const pageB = await openHarness(contextB)
    await attachVirtualAuthenticator(pageA, { automaticPresenceSimulation: true })

    try {
      await pageA.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        await k.enroll('passkey', { name: 'MultiTab Key', password })
        await k.json('POST', '/logout')
      }, user)

      // Issue 6 login option challenges in session A (window holds 5, evicting #1).
      const issued = await pageA.evaluate(async () => {
        const k = (window as any).__keyring
        const all = []
        for (let i = 0; i < 6; i++) {
          all.push((await k.json('GET', '/login/passkey/options')).options)
        }

        return all
      })

      // Sign challenges #1 (evicted) and #2 (oldest retained) in real Chromium CDP.
      const assertions = await pageA.evaluate(async ({ first, second, third }) => {
        const k = (window as any).__keyring

        return {
          cred1: await k.getCredential(first),
          cred2: await k.getCredential(second),
          cred3: await k.getCredential(third),
        }
      }, { first: issued[0], second: issued[1], third: issued[2] })

      // Challenge #1 was evicted -> 422.
      const evictedStatus = await pageA.evaluate(async (credential) => {
        try {
          await (window as any).__keyring.json('POST', '/login/passkey', { credential })
          return 200
        } catch (err: any) {
          return err?.status ?? -1
        }
      }, assertions.cred1)
      expect(evictedStatus).toBe(422)

      // Challenge #3 from session A cannot be redeemed in separate session B -> 422.
      const crossSessionStatus = await pageB.evaluate(async (credential) => {
        try {
          await (window as any).__keyring.json('POST', '/login/passkey', { credential })
          return 200
        } catch (err: any) {
          return err?.status ?? -1
        }
      }, assertions.cred3)
      expect(crossSessionStatus).toBe(422)

      // Challenge #2 STILL succeeds in session A -> 200!
      const retained = await pageA.evaluate(async (credential) => {
        const k = (window as any).__keyring
        const ans = await k.json('POST', '/login/passkey', { credential })
        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return { status: ans.status, authenticated: sessions.status === 200 }
      }, assertions.cred2)
      expect(retained).toEqual({ status: 'authenticated', authenticated: true })
    } finally {
      await contextA.close()
      await contextB.close()
    }
  })

  test('Chromium: non-secure context degrades gracefully without fetching login options or throwing', async () => {
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)

    try {
      const outcome = await page.evaluate(async () => {
        const k = (window as any).__keyring
        Object.defineProperty(window, 'isSecureContext', { value: false, configurable: true })

        let optionsFetched = 0
        const realFetch = window.fetch.bind(window)
        window.fetch = ((input: any, init?: any) => {
          const url = typeof input === 'string' ? input : input?.url ?? ''
          if (url.includes('/login/passkey/options')) {
            optionsFetched++
          }

          return realFetch(input, init)
        }) as any

        const supported = k.supportsWebAuthn()
        const autofill = await k.supportsAutofill()
        const login = k.headless.passkeyLogin({ autofill: true, navigate: () => {} }, () => {})
        await login.start()
        await new Promise(r => setTimeout(r, 50))
        login.stop()
        window.fetch = realFetch

        return { supported, autofill, optionsFetched }
      })

      expect(outcome).toEqual({ supported: false, autofill: false, optionsFetched: 0 })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: deleted-on-server stale passkey still in authenticator is rejected cleanly and password login still works', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    await attachVirtualAuthenticator(page, { automaticPresenceSimulation: true })

    try {
      const outcome = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        const enrolled = await k.enroll('passkey', { name: 'Deleted Key', password })
        // Remove the passkey on the server while it remains stored in the browser/password manager.
        await k.removeAuthenticator(enrolled.authenticator.id, password)
        await k.json('POST', '/logout')

        // Attempting usernameless passkey login with the stale credential must fail cleanly with 422.
        let staleStatus = 200
        try {
          const credential = await k.passkeyCredential('passkey')
          await k.json('POST', '/login/passkey', { credential })
        } catch (err: any) {
          staleStatus = err?.status ?? -1
        }
        const afterStale = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        // User can still sign in cleanly with their password on the same page.
        const pwd = await k.json('POST', '/login', { email, password })
        const afterPwd = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })

        return {
          staleStatus,
          authedAfterStale: afterStale.status === 200,
          pwdStatus: pwd.status,
          authedAfterPwd: afterPwd.status === 200,
        }
      }, user)

      expect(outcome).toEqual({
        staleStatus: 422,
        authedAfterStale: false,
        pwdStatus: 'authenticated',
        authedAfterPwd: true,
      })
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: cookie-less bearer-token SPA mode enrolls passkey, rotates tokens safely on overlap, and signs in with passkey', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await context.newPage()
    // Do NOT prime cookies via /login — stay 100% cookie-less in bearer SPA mode!
    await page.goto(`${baseUrl}/__e2e__/app.html`, { waitUntil: 'domcontentloaded' })
    await page.waitForFunction(() => Boolean((window as any).__keyring))
    await attachVirtualAuthenticator(page, { automaticPresenceSimulation: true })

    try {
      const outcome = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        let token: string | null = null
        k.configureRequests({
          bearerToken: {
            get: () => token,
            set: (next: string) => {
              token = next
            },
          },
        })

        // Overlapping tokenless GET /login/passkey/options and mutating POST /login:
        // the authenticated token from POST /login must win over the guest token!
        const [optsRes, loginRes] = await Promise.all([
          k.json('GET', '/login/passkey/options'),
          k.json('POST', '/login', { email, password }),
        ])
        const tokenAfterLogin = token

        // Enroll a real CTAP2 passkey over bearer token (no cookies).
        const enrolled = await k.enroll('passkey', { name: 'Bearer SPA Key', password })
        await k.json('POST', '/logout')

        // Sign in with ONLY the passkey over bearer token!
        const credential = await k.passkeyCredential('passkey')
        const pkLogin = await k.json('POST', '/login/passkey', { credential })
        const sessions = await k.listSessions()

        return {
          hasOptionsChallenge: typeof optsRes.options?.challenge === 'string',
          loginStatus: loginRes.status,
          hadToken: Boolean(tokenAfterLogin),
          enrolledName: enrolled.authenticator.name,
          pkLoginStatus: pkLogin.status,
          sessionCount: sessions.length,
        }
      }, user)

      // No session or XSRF cookies (including HttpOnly) were set in bearer-token SPA mode.
      const cookies = await context.cookies()
      const authCookies = cookies.filter(c => /session|xsrf|remember/i.test(c.name))
      expect(authCookies).toEqual([])

      expect(outcome).toEqual({
        hasOptionsChallenge: true,
        loginStatus: 'authenticated',
        hadToken: true,
        enrolledName: 'Bearer SPA Key',
        pkLoginStatus: 'authenticated',
        sessionCount: 1,
      })
    } finally {
      await context.close()
    }
  })

  test('WebKit (Safari engine): real @keyringjs/keyring bundle handles support checks, password sign-in cookies/XSRF, and synthetic credential serialization', async () => {
    if (!webkitBrowser) {
      return
    }
    const user = await createUser()
    const context = await webkitBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)

    try {
      const outcome = await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        const hasWebAuthn = k.supportsWebAuthn()
        // Must never throw an unhandled rejection in WebKit.
        const hasAutofill = await k.supportsAutofill()

        // Real password login + XSRF-TOKEN + session cookie round-trip in WebKit.
        const login = await k.json('POST', '/login', { email, password })
        const sessions = await fetch('/user/sessions', { headers: { Accept: 'application/json' } })
        await k.json('POST', '/logout')

        // Base64URL padding + synthetic credential serialization in WebKit engine.
        const decoded = Array.from(new Uint8Array(k.fromBase64Url(' AQID= ')))

        return {
          hasWebAuthn: typeof hasWebAuthn === 'boolean',
          hasAutofill: typeof hasAutofill === 'boolean',
          loginStatus: login.status,
          authenticated: sessions.status === 200,
          decoded,
        }
      }, user)

      expect(outcome).toEqual({
        hasWebAuthn: true,
        hasAutofill: true,
        loginStatus: 'authenticated',
        authenticated: true,
        decoded: [1, 2, 3],
      })
    } finally {
      await context.close()
    }
  })
})
