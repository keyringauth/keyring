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

// The NotAllowedError messages browsers reject autofill with: Safari's when the
// document isn't focused, and Chromium's generic one for a cancelled prompt
// (which 1Password's refusals look like too).
const NOT_FOCUSED = 'The document is not focused.'
const NOT_ALLOWED = 'The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client.'

// How long to wait to prove autofill was NOT offered again. A wrongly re-armed
// request only starts synchronously from the event while the shared WebAuthn
// lock is free; if an earlier request still holds it, the new one waits up to
// ABORT_SETTLE_MS (150ms in js/src/challenge.ts) first. Then it fetches options,
// which the request listener hears of asynchronously. Keep this well above
// 150ms so a wrong request has time to show up.
const QUIET_MS = 300

/**
 * What the fake navigator.credentials.get() does with each conditional request,
 * in order (requests past the end stay pending until aborted):
 * - reject: turn it down at once with a NotAllowedError carrying `message`.
 * - handoff: 1Password turning autofill into its own sheet. The sheet takes
 *   focus (blur), then `after` ms later the request is turned down with
 *   `message`. With `focusBack`, focus returns to the page just before that,
 *   as when the user cancels the sheet. Ignores AbortSignal throughout.
 * - late: ignores AbortSignal and waits for releaseLate(), then hands over a
 *   real credential from the CDP authenticator (and sets lateResolved).
 * - pending: waits until aborted, as a browser's autofill does.
 */
type ConditionalStep =
  | { kind: 'reject', message: string }
  | { kind: 'handoff', message: string, after: number, focusBack: boolean }
  | { kind: 'late' }
  | { kind: 'pending' }

interface AutofillFake {
  conditional: number
  modal: number
  settled: number
  lateResolved: boolean
  states: Array<{ processing: boolean, error: string | null }>
  destinations: number
}

/**
 * Stub document.hasFocus() and document.visibilityState (headless Chromium
 * always says focused and visible) and navigator.credentials.get(), then mount the real headless passkeyLogin()
 * with autofill on, so the built bundle's own focus, blur and
 * visibilitychange listeners decide when autofill is offered again.
 */
async function mountAutofill(page: Page, plan: ConditionalStep[], { focused = true, visible = true, modalPlan = [] as Array<'cancel' | 'real'> } = {}): Promise<void> {
  await page.evaluate(async ({ plan, focused, visible, modalPlan }) => {
    const k = (window as any).__keyring
    const realGet = navigator.credentials.get.bind(navigator.credentials)
    const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
    const fake = {
      focused,
      visible,
      conditional: 0,
      modal: 0,
      settled: 0,
      lateResolved: false,
      states: [] as Array<{ processing: boolean, error: string | null }>,
      destinations: [] as unknown[],
      releaseLate: () => {},
      setFocus(next: boolean) {
        fake.focused = next
        window.dispatchEvent(new Event(next ? 'focus' : 'blur'))
      },
      setVisible(next: boolean) {
        fake.visible = next
        document.dispatchEvent(new Event('visibilitychange'))
      },
      login: null as any,
    }
    ;(window as any).__fake = fake

    document.hasFocus = () => fake.focused
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (fake.visible ? 'visible' : 'hidden') })
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => !fake.visible })

    navigator.credentials.get = (async (options: any) => {
      if (options?.mediation !== 'conditional') {
        if ((modalPlan[fake.modal++] ?? 'real') === 'cancel') {
          throw new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError')
        }

        return realGet(options)
      }

      const step = plan[fake.conditional++] ?? { kind: 'pending' }

      try {
        switch (step.kind) {
          case 'reject':
            throw new DOMException(step.message, 'NotAllowedError')
          case 'handoff':
            fake.setFocus(false)
            await sleep(step.after)
            if (step.focusBack) {
              fake.setFocus(true)
            }
            throw new DOMException(step.message, 'NotAllowedError')
          case 'late':
            await new Promise<void>((resolve) => {
              fake.releaseLate = resolve
            })

            const credential = await realGet({ publicKey: options.publicKey })
            fake.lateResolved = credential !== null

            return credential
          default:
            return await new Promise((_resolve, reject) => {
              options?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true })
            })
        }
      } finally {
        fake.settled++
      }
    }) as any

    fake.login = k.headless.passkeyLogin(
      { autofill: true, navigate: (to: unknown) => fake.destinations.push(to) },
      (s: any) => fake.states.push({ processing: s.processing, error: s.error }),
    )
    await fake.login.start()
  }, { plan, focused, visible, modalPlan })
}

async function autofillFake(page: Page): Promise<AutofillFake> {
  return await page.evaluate(() => {
    const fake = (window as any).__fake

    return { conditional: fake.conditional, modal: fake.modal, settled: fake.settled, lateResolved: fake.lateResolved, states: fake.states, destinations: fake.destinations.length }
  })
}

/** Wait until the fake has seen `conditional` requests and `settled` of them have finished. */
async function waitForAutofill(page: Page, conditional: number, settled = 0): Promise<void> {
  await page.waitForFunction(({ conditional, settled }) => {
    const fake = (window as any).__fake

    return fake.conditional >= conditional && fake.settled >= settled
  }, { conditional, settled }, { timeout: 5000 })
}

/** Set whether the page has focus and fire the focus or blur event a real return or departure fires. */
async function setFocus(page: Page, focused: boolean): Promise<void> {
  await page.evaluate(next => (window as any).__fake.setFocus(next), focused)
}

/** Set whether the tab is visible and fire visibilitychange, as switching tabs does. */
async function setVisible(page: Page, visible: boolean): Promise<void> {
  await page.evaluate(next => (window as any).__fake.setVisible(next), visible)
}

/**
 * Fire focus, blur or visibilitychange without changing whether the page has
 * focus or is visible: the stray events Safari and 1Password send a window
 * that hasn't got focus.
 */
async function strayEvents(page: Page, events: Array<'focus' | 'blur' | 'visibilitychange'>): Promise<void> {
  await page.evaluate((events) => {
    for (const event of events) {
      (event === 'visibilitychange' ? document : window).dispatchEvent(new Event(event))
    }
  }, events)
}

/**
 * Switch away and back `cycles` times, `gap` ms apart: the tab is hidden
 * and loses focus (visibilitychange, blur), then is shown and focused again
 * (visibilitychange, focus), as a real tab switch does.
 */
async function leaveAndReturn(page: Page, cycles: number, gap = 50): Promise<void> {
  for (let i = 0; i < cycles; i++) {
    await setVisible(page, false)
    await setFocus(page, false)
    await page.waitForTimeout(gap)
    await setVisible(page, true)
    await setFocus(page, true)
    await page.waitForTimeout(gap)
  }
}

/** Count the usernameless options fetches and passkey sign-in posts the page sends. */
function countPasskeyRequests(page: Page): { options: number, posts: number } {
  const counts = { options: 0, posts: 0 }
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname
    if (request.method() === 'GET' && path === '/login/passkey/options') {
      counts.options++
    }
    if (request.method() === 'POST' && path === '/login/passkey') {
      counts.posts++
    }
  })

  return counts
}

/** Poll until `check` passes, for counts the request listener updates asynchronously. */
async function until(check: () => boolean, timeout = 5000): Promise<void> {
  const deadline = Date.now() + timeout
  while (!check()) {
    if (Date.now() >= deadline) {
      throw new Error(`until() timed out after ${timeout}ms`)
    }
    await Bun.sleep(25)
  }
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
        for (let i = 0; i < 40 && recorded.length === 0; i++) {
          await new Promise(r => setTimeout(r, 25))
        }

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
      const requests = countPasskeyRequests(page)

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
      expect(requests.options).toBe(3)
      expect(outcome.destinationStatus).toBe('authenticated')
      expect(outcome.authenticated).toBe(true)
      // Touch cdp/authenticatorId to confirm it stayed healthy.
      const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId })
      expect(credentials.length).toBe(1)
    } finally {
      await context.close()
    }
  })

  test('Chromium: autofill turned down with Safari\'s "document is not focused" is offered again once on a real return, never on stray focus events', async () => {
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    const requests = countPasskeyRequests(page)

    try {
      // The page mounts without focus (Safari's window behind another app), so
      // the browser turns autofill down.
      await mountAutofill(page, [{ kind: 'reject', message: NOT_FOCUSED }], { focused: false })
      await waitForAutofill(page, 1, 1)

      // Safari and 1Password fire focus and visibilitychange at a window that
      // still hasn't got focus: those must not ask again.
      await strayEvents(page, ['focus', 'visibilitychange', 'focus'])
      await page.waitForTimeout(QUIET_MS)
      expect((await autofillFake(page)).conditional).toBe(1)
      expect(requests.options).toBe(1)

      // The user really comes back: autofill is offered once more.
      await setFocus(page, true)
      await waitForAutofill(page, 2)
      await until(() => requests.options >= 2)
      expect(requests.options).toBe(2)

      // That request is waiting, so switching away and back again asks nothing more.
      await leaveAndReturn(page, 2)
      await page.waitForTimeout(QUIET_MS)
      const fake = await autofillFake(page)
      expect(fake.conditional).toBe(2)
      expect(fake.modal).toBe(0)
      expect(requests.options).toBe(2)
      expect(fake.states.every(s => s.error === null && !s.processing)).toBe(true)
    } finally {
      await context.close()
    }
  })

  test('Chromium: autofill that fails while the tab is hidden is offered again once the tab is visible and focused, not on visibilitychange alone', async () => {
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    const requests = countPasskeyRequests(page)

    try {
      // The page mounts in a background tab and autofill fails there. The
      // generic message shows it's being hidden, not the wording, that counts.
      // The extra refusals are only reached if autofill loops.
      await mountAutofill(page, Array.from({ length: 4 }, () => ({ kind: 'reject' as const, message: NOT_ALLOWED })), { focused: false, visible: false })
      await waitForAutofill(page, 1, 1)

      // The tab is shown but the window hasn't got focus yet: not yet.
      await setVisible(page, true)
      await strayEvents(page, ['focus'])
      await page.waitForTimeout(QUIET_MS)
      expect((await autofillFake(page)).conditional).toBe(1)
      expect(requests.options).toBe(1)

      // Focus comes back: offered once. That one is refused with the page in
      // view and focused, so switching away and back asks nothing more.
      await setFocus(page, true)
      await waitForAutofill(page, 2, 2)
      await leaveAndReturn(page, 3)
      await page.waitForTimeout(QUIET_MS)

      const fake = await autofillFake(page)
      expect(fake.conditional).toBe(2)
      expect(fake.modal).toBe(0)
      expect(requests.options).toBe(2)
    } finally {
      await context.close()
    }
  })

  test('Chromium: autofill cancelled while the page is in view and focused is never offered again on focus, blur or visibilitychange', async () => {
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    const requests = countPasskeyRequests(page)

    try {
      // The user dismisses autofill (or 1Password refuses it) with the page in
      // view and focused. The extra refusals are only reached if autofill
      // loops, so a loop shows up as a growing count.
      await mountAutofill(page, Array.from({ length: 4 }, () => ({ kind: 'reject' as const, message: NOT_ALLOWED })))
      await waitForAutofill(page, 1, 1)

      await leaveAndReturn(page, 3)
      await strayEvents(page, ['focus', 'visibilitychange', 'blur', 'focus'])
      await page.waitForTimeout(QUIET_MS)

      const fake = await autofillFake(page)
      expect(fake.conditional).toBe(1)
      expect(fake.modal).toBe(0)
      expect(requests.options).toBe(1)
      expect(fake.states.every(s => s.error === null && !s.processing)).toBe(true)
    } finally {
      await context.close()
    }
  })

  test('Chromium: locked 1Password hand-off refused while the page has no focus is offered again once per real return and stops once its sheet is cancelled in view', async () => {
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    const requests = countPasskeyRequests(page)

    try {
      // 1Password turns each autofill request into its unlock sheet, which takes focus.
      const cancelledInView = { kind: 'handoff' as const, message: NOT_ALLOWED, after: 150, focusBack: true }
      await mountAutofill(page, [
        // 1. The browser then says the document isn't focused.
        { kind: 'handoff', message: NOT_FOCUSED, after: 150, focusBack: false },
        // 2. Offered again on the real return; this time focus comes back before
        //    the "not focused" refusal lands, so it's offered once straight away.
        { kind: 'handoff', message: NOT_FOCUSED, after: 150, focusBack: true },
        // 3. The user cancels the sheet and is back on the page: no more.
        cancelledInView,
        // Only reached if autofill loops, opening the sheet again and again.
        cancelledInView,
        cancelledInView,
        cancelledInView,
      ])
      await waitForAutofill(page, 1, 1)

      await strayEvents(page, ['focus', 'visibilitychange'])
      await page.waitForTimeout(QUIET_MS)
      expect((await autofillFake(page)).conditional).toBe(1)
      expect(requests.options).toBe(1)

      await setFocus(page, true)
      await waitForAutofill(page, 3, 3)

      await leaveAndReturn(page, 3)
      await page.waitForTimeout(QUIET_MS)

      const fake = await autofillFake(page)
      expect(fake.conditional).toBe(3)
      expect(fake.modal).toBe(0)
      expect(requests.options).toBe(3)
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: a late credential from an aborted autofill (1Password ignoring abort) after the button is ignored', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    await attachVirtualAuthenticator(page)

    try {
      await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        await k.enroll('passkey', { name: 'Late Key', password })
        await k.json('POST', '/logout')
      }, user)

      const requests = countPasskeyRequests(page)
      await mountAutofill(page, [{ kind: 'late' }], { modalPlan: ['cancel'] })
      await waitForAutofill(page, 1)

      // The button aborts autofill (ignored by the fake), waits out the
      // settle window, and the user cancels the modal prompt.
      await page.evaluate(() => (window as any).__fake.login.signIn())
      const afterButton = await autofillFake(page)
      expect(afterButton.modal).toBe(1)
      expect(afterButton.states.at(-1)).toEqual({ processing: false, error: null })

      // Now the abandoned autofill request hands over a real passkey.
      await page.evaluate(() => (window as any).__fake.releaseLate())
      await waitForAutofill(page, 1, 1)
      await page.waitForTimeout(QUIET_MS)

      const fake = await autofillFake(page)
      expect(fake.lateResolved).toBe(true)
      expect(fake.conditional).toBe(1)
      expect(fake.states).toEqual(afterButton.states)
      expect(fake.destinations).toBe(0)
      // One fetch for autofill, one for the button.
      expect(requests.options).toBe(2)
      expect(requests.posts).toBe(0)

      const authenticated = await page.evaluate(async () => (await fetch('/user/sessions', { headers: { Accept: 'application/json' } })).status === 200)
      expect(authenticated).toBe(false)
    } finally {
      await context.close()
    }
  })

  test('Chromium CDP: once the button\'s passkey is refused, autofill is not offered again on focus until a bfcache restore', async () => {
    const user = await createUser()
    const context = await chromiumBrowser.newContext()
    await attachHarnessRoutes(context)
    const page = await openHarness(context)
    await attachVirtualAuthenticator(page)

    try {
      // A passkey still in the authenticator but removed on the server, so the button's sign in gets a 422.
      await page.evaluate(async ({ email, password }) => {
        const k = (window as any).__keyring
        await k.json('POST', '/login', { email, password })
        const enrolled = await k.enroll('passkey', { name: 'Stale Key', password })
        await k.removeAuthenticator(enrolled.authenticator.id, password)
        await k.json('POST', '/logout')
      }, user)

      const requests = countPasskeyRequests(page)
      await mountAutofill(page, [])
      await waitForAutofill(page, 1)

      // The cancelled-prompt test above covers a cancelled button; a refused
      // passkey is the case where autofill would otherwise be offered again
      // straight after the button (as it is after a refused autofill pick).
      await page.evaluate(() => (window as any).__fake.login.signIn())
      await page.waitForFunction(() => {
        const last = (window as any).__fake.states.at(-1)

        return last && !last.processing && last.error
      }, undefined, { timeout: 5000 })
      await until(() => requests.posts >= 1)

      await leaveAndReturn(page, 3)
      await page.waitForTimeout(QUIET_MS)
      const afterButton = await autofillFake(page)
      expect(afterButton.conditional).toBe(1)
      expect(afterButton.modal).toBe(1)
      expect(requests.options).toBe(2)
      expect(requests.posts).toBe(1)

      // Back from the bfcache is a fresh visit: autofill is offered again.
      await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })))
      await waitForAutofill(page, 2)
      await until(() => requests.options >= 3)
      expect(requests.options).toBe(3)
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
