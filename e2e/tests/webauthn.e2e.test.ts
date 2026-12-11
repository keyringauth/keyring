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

async function attachVirtualAuthenticator(page: Page, options: { automaticPresenceSimulation?: boolean } = {}): Promise<{ cdp: CDPSession, authenticatorId: string }> {
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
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
