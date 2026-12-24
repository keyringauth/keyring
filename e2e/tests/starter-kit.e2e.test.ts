import { Database } from 'bun:sqlite'
import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { chromium, type Browser, type CDPSession, type Page, type Route } from 'playwright-core'
import { totp } from '../../contract/src/totp'

/** One of the kit's servers that e2e/bin/run-e2e-ui starts, with the log its mailer writes to. */
interface KitServer {
  url: string
  log: string
}

function server(name: string): KitServer {
  const url = process.env[`${name}_URL`]
  const log = process.env[`${name}_LOG`]
  if (!url || !log) {
    throw new Error(`${name}_URL and ${name}_LOG must be set (run via e2e/bin/run-e2e-ui).`)
  }

  return { url, log }
}

// The kit's defaults: a password, and a second factor for everyone.
const kit = server('KEYRING_UI')
// Emailed sign-in codes and "Last used" on, with the password, and no second factor needed.
const emailKit = server('KEYRING_UI_EMAIL')
// Emailed sign-in codes with no password.
const passwordlessKit = server('KEYRING_UI_PASSWORDLESS')
// Default settings in its own database, for account-freeze bypass tests.
const freezeKit = server('KEYRING_UI_FREEZE')
const uiUrl = kit.url

let browser: Browser

async function attachVirtualAuthenticator(
  page: Page,
  automaticPresenceSimulation = true,
  extra: { cdp?: CDPSession, transport?: 'internal' | 'usb' } = {},
): Promise<{ cdp: CDPSession, authenticatorId: string }> {
  const cdp = extra.cdp ?? await page.context().newCDPSession(page)
  if (!extra.cdp) {
    await cdp.send('WebAuthn.enable')
  }
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: extra.transport ?? 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation,
    },
  })

  return { cdp, authenticatorId }
}

/**
 * Run `action`, then turn the authenticator's presence on before the browser
 * asks it. A virtual authenticator answers a request with the presence it had
 * when the request started, so turning it on after the action races the
 * page's own request for the WebAuthn options. This holds `method` requests
 * to `path` until presence is on. With `wait`, it waits for one to be held
 * first, for a request the action sends after it returns.
 */
async function holdUntilPresence(
  page: Page,
  cdp: CDPSession,
  authenticatorId: string,
  hold: { method: string, path: string, wait?: boolean },
  action: () => Promise<unknown>,
): Promise<void> {
  let release!: () => void
  const gate = new Promise<void>((r) => {
    release = r
  })
  const held: Promise<void>[] = []
  const matcher = (url: URL) => url.pathname === hold.path
  const handler = (route: Route) => {
    if (route.request().method() !== hold.method) {
      return route.fallback()
    }
    const handled = gate.then(() => route.fallback())
    held.push(handled)

    return handled
  }

  await page.route(matcher, handler)
  try {
    await action()
    for (let attempt = 0; hold.wait && held.length === 0; attempt++) {
      if (attempt === 300) {
        throw new Error(`No ${hold.method} ${hold.path} request to hold`)
      }
      await Bun.sleep(50)
    }
    await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: true })
  } finally {
    release()
    await Promise.all(held)
    await page.unroute(matcher, handler)
  }
}

/**
 * Click a button that starts a passkey sign-in, holding the page's fetch of
 * /login/passkey/options until the authenticator's presence is on.
 */
async function clickWithPresence(
  page: Page,
  cdp: CDPSession,
  authenticatorId: string,
  name: string,
): Promise<void> {
  await holdUntilPresence(page, cdp, authenticatorId, { method: 'GET', path: '/login/passkey/options' }, () =>
    page.getByRole('button', { name }).click())
}

/** The text of the newest email logged to `email` whose subject is `subject`, after `sinceOffset`. */
async function waitForMail(app: KitServer, email: string, subject: string, sinceOffset: number): Promise<string> {
  for (let attempt = 0; attempt < 60; attempt++) {
    const line = readFileSync(app.log, 'utf8')
      .slice(sinceOffset)
      .split('\n')
      .filter(l => l.includes(email) && l.includes(`subject="${subject}"`))
      .pop()
    if (line) {
      return line
    }
    await Bun.sleep(50)
  }

  throw new Error(`No "${subject}" email logged for ${email}`)
}

/**
 * The login page's autofill fetches /login/passkey/options as it loads.
 * Following the verification link gives the session a new ID; an options
 * answer landing after that would set the old session's cookie again, and
 * the password sign in after it would fail. So the tests wait for it first.
 */
function waitForAutofillOptions(page: Page): Promise<unknown> {
  return page.waitForResponse(res => new URL(res.url()).pathname === '/login/passkey/options')
}

function logOffset(app: KitServer): number {
  return readFileSync(app.log, 'utf8').length
}

async function waitForVerificationLink(email: string, sinceOffset: number, app: KitServer = kit): Promise<string> {
  const origin = new URL(app.url).origin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const pattern = new RegExp(`${origin}/email/verify/[^\\s"'<>\\])\\\\]+`, 'g')

  for (let attempt = 0; attempt < 60; attempt++) {
    const content = readFileSync(app.log, 'utf8').slice(sinceOffset)
    if (content.includes(email)) {
      const matches = [...content.matchAll(pattern)]
      if (matches.length > 0) {
        return matches[matches.length - 1]![0].replaceAll('&amp;', '&').replace(/\\u0026/g, '&')
      }
    }
    await Bun.sleep(50)
  }

  throw new Error(`No verification link logged for ${email}`)
}

async function registerAndVerifyUser(page: Page, email: string, password: string, app: KitServer = kit): Promise<void> {
  const offset = logOffset(app)

  // 1. Register -> lands on /login without leaking whether the address existed.
  await page.goto(`${app.url}/register`, { waitUntil: 'networkidle' })
  await page.getByLabel('Name').fill('Taylor Otwell')
  await page.getByLabel('Email address').fill(email)
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByLabel('Confirm password').fill(password)
  const autofillOptions = waitForAutofillOptions(page)
  await page.getByRole('button', { name: 'Create account' }).click()
  await page.waitForURL('**/login')
  await autofillOptions

  // 2. Follow the emailed verification link -> Keyring parks the link in the session and redirects to /login.
  const verifyUrl = await waitForVerificationLink(email, offset, app)
  await page.goto(verifyUrl, { waitUntil: 'networkidle' })
  await page.waitForURL('**/login')

  // Verify /login DOM hardening: autocomplete="username webauthn" and NO autofocus.
  const emailInput = page.locator('#email')
  expect(await emailInput.getAttribute('autocomplete')).toBe('username webauthn')
  expect(await emailInput.getAttribute('autofocus')).toBeNull()

  // 3. Sign in -> Keyring verifies the address from the followed link and REQUIRE_SECOND_FACTOR
  //    routes straight to /settings/security (without it, to /dashboard).
  await emailInput.fill(email)
  await page.locator('#password').fill(password)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await page.waitForURL(app === kit || app === freezeKit ? '**/settings/security' : '**/dashboard')
}

async function signOut(page: Page): Promise<void> {
  await page.evaluate(async () => {
    const xsrf = document.cookie
      .split('; ')
      .find(row => row.startsWith('XSRF-TOKEN='))
      ?.slice('XSRF-TOKEN='.length)
    await fetch('/logout', {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        ...(xsrf ? { 'X-XSRF-TOKEN': decodeURIComponent(xsrf) } : {}),
      },
    })
  })
}

beforeAll(async () => {
  browser = await chromium.launch({ headless: true })
})

afterAll(async () => {
  await browser?.close()
})

// Kept strictly at 5 account registrations so the suite exercises the starter kit's
// real production 6/min per-IP registration rate limit without disabling throttling.
describe('Starter Kit React 19 + Inertia real-browser UI E2E', () => {
  test('full real UI flow: onboarding, passkey enrollment, conditional autofill, explicit click, and password + 2FA with zero stray passkey POSTs', async () => {
    const email = `e2e-full-${crypto.randomUUID()}@example.test`
    const password = 'correct-horse-battery-staple'

    const context = await browser.newContext()
    const page = await context.newPage()
    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(err.message))
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page, true)

    try {
      // 1. Register, verify email, land on forced /settings/security enrollment page.
      await registerAndVerifyUser(page, email, password)
      await page.getByText('Add a second factor to carry on').waitFor({ state: 'visible' })

      // 2. Enroll a passkey through the real AddSignInMethod React dialog + Chromium CDP CTAP2.
      await page.getByRole('button', { name: 'Add passkey' }).click()
      await page.locator('#method-name').fill('MacBook Touch ID')
      await page.locator('#method-password').fill(password)
      await page.getByRole('button', { name: 'Continue' }).click()

      // Recovery codes card appears -> acknowledge -> Continue -> lands on /dashboard!
      await page.getByText('Your recovery codes').waitFor({ state: 'visible' })
      await page.getByRole('button', { name: "I've saved them" }).click()
      await page.getByRole('link', { name: 'Continue' }).click()
      await page.waitForURL('**/dashboard')
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      // 3. Real Chromium Conditional UI (mediation: 'conditional') autofill on /login -> /dashboard!
      await signOut(page)
      await page.goto(`${uiUrl}/login`, { waitUntil: 'domcontentloaded' })
      await page.waitForURL('**/dashboard', { timeout: 15000 })
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      // 4. Explicit "Sign in with a passkey" button click on /login (pause autofill presence until click).
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false })
      await signOut(page)
      await page.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      await clickWithPresence(page, cdp, authenticatorId, 'Sign in with a passkey')
      await page.waitForURL('**/dashboard', { timeout: 15000 })
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      // 5. Password sign-in while conditional autofill is armed -> zero stray /login/passkey POSTs ->
      //    /login/challenge -> SecurityKey React component 2FA passkey -> /dashboard!
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false })
      await signOut(page)

      let strayPasskeyPosts = 0
      const trackPasskey = (req: any) => {
        if (req.method() === 'POST' && new URL(req.url()).pathname === '/login/passkey') {
          strayPasskeyPosts++
        }
      }
      page.on('request', trackPasskey)

      await page.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      await page.locator('#email').fill(email)
      await page.locator('#password').fill(password)
      // The challenge page asks the authenticator as it mounts, with the options in its props,
      // so the password's POST, which redirects there, is held until presence is on. (Playwright
      // doesn't route the redirected GET.) Autofill's request was started with presence off, so
      // it still can't answer: strayPasskeyPosts stays 0.
      await holdUntilPresence(page, cdp, authenticatorId, { method: 'POST', path: '/login', wait: true }, () =>
        page.getByRole('button', { name: 'Sign in', exact: true }).click())
      await page.waitForURL('**/dashboard', { timeout: 15000 })
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })
      page.off('request', trackPasskey)

      expect(strayPasskeyPosts).toBe(0)
      expect(pageErrors).toEqual([])
    } finally {
      await context.close()
    }
  })

  test('AddSignInMethod Escape abort mid-ceremony and real /login 1Password ignored-AbortSignal conditional UI with zero ghost prompts', async () => {
    const email = `e2e-1p-${crypto.randomUUID()}@example.test`
    const password = 'correct-horse-battery-staple'

    const context = await browser.newContext()
    const page = await context.newPage()
    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(err.message))
    await attachVirtualAuthenticator(page, true)

    try {
      await registerAndVerifyUser(page, email, password)

      // 1. Closing AddSignInMethod dialog with Escape mid-createCredential aborts cleanly and allows reopening.
      await page.evaluate(() => {
        const realCreate = navigator.credentials.create.bind(navigator.credentials)
        let calls = 0
        ;(window as any).__createStarted = 0
        ;(window as any).__createAborted = 0

        navigator.credentials.create = ((opts: any) => {
          calls++
          if (calls === 1) {
            ;(window as any).__createStarted++

            return new Promise((_resolve, reject) => {
              opts?.signal?.addEventListener('abort', () => {
                ;(window as any).__createAborted++
                reject(new DOMException('Aborted on dialog close', 'AbortError'))
              }, { once: true })
            })
          }

          return realCreate(opts)
        }) as any
      })

      await page.getByRole('button', { name: 'Add passkey' }).click()
      await page.locator('#method-name').fill('Aborted Key')
      await page.locator('#method-password').fill(password)
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.waitForFunction(() => (window as any).__createStarted === 1)
      await page.keyboard.press('Escape')
      await page.waitForFunction(() => (window as any).__createAborted === 1)

      // Reopen dialog and complete real CDP passkey enrollment.
      await page.getByRole('button', { name: 'Add passkey' }).click()
      await page.locator('#method-name').fill('1Password Mac')
      await page.locator('#method-password').fill(password)
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.getByText('Your recovery codes').waitFor({ state: 'visible' })
      await signOut(page)

      // 2. Inject 1Password's conditional-UI wrapper before visiting /login.
      await page.addInitScript(() => {
        const realGet = navigator.credentials.get.bind(navigator.credentials)
        const recorded: Array<{ mediation: unknown, hasTimeout: boolean }> = []
        let release!: () => void
        const hold = new Promise<void>((r) => {
          release = r
        })

        ;(window as any).__1p = { recorded, release: () => release() }
        navigator.credentials.get = (async (options: any) => {
          recorded.push({
            mediation: options?.mediation,
            hasTimeout: Boolean(options?.publicKey && 'timeout' in options.publicKey),
          })

          if (options?.mediation === 'conditional') {
            await hold
            throw new DOMException('Extension timeout', 'NotAllowedError')
          }

          return realGet(options)
        }) as any
      })

      await page.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      await page.waitForFunction(() => (window as any).__1p?.recorded?.length >= 1)

      const startedAt = Date.now()
      await page.getByRole('button', { name: 'Sign in with a passkey' }).click()
      await page.waitForURL('**/dashboard')
      const elapsedMs = Date.now() - startedAt

      const report = await page.evaluate(async () => {
        const state = (window as any).__1p
        const modalBefore = state.recorded.filter((r: any) => r.mediation !== 'conditional').length
        state.release()
        await new Promise(r => setTimeout(r, 150))
        const modalAfter = state.recorded.filter((r: any) => r.mediation !== 'conditional').length

        return {
          recorded: state.recorded,
          modalBefore,
          modalAfter,
        }
      })

      expect(report.recorded[0]).toEqual({ mediation: 'conditional', hasTimeout: false })
      expect(report.recorded[1]).toEqual({ mediation: undefined, hasTimeout: true })
      expect(elapsedMs).toBeLessThan(3000)
      expect(report.modalBefore).toBe(1)
      expect(report.modalAfter).toBe(1)
      expect(pageErrors).toEqual([])
    } finally {
      await context.close()
    }
  })

  test('passkey management, stale deleted key in authenticator, and two-tab /login CSRF/session rotation race', async () => {
    const email = `e2e-mgmt-${crypto.randomUUID()}@example.test`
    const password = 'correct-horse-battery-staple'

    const context = await browser.newContext()
    const page = await context.newPage()
    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(err.message))
    const { cdp, authenticatorId: key1 } = await attachVirtualAuthenticator(page, true, { transport: 'internal' })

    try {
      await registerAndVerifyUser(page, email, password)

      // 1. Enroll Passkey 1 (internal).
      await page.getByRole('button', { name: 'Add passkey' }).click()
      await page.locator('#method-name').fill('Old MacBook')
      await page.locator('#method-password').fill(password)
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.getByText('Your recovery codes').waitFor({ state: 'visible' })
      await page.getByRole('button', { name: "I've saved them" }).click()

      // 2. Pause Key 1 and attach a 2nd USB virtual authenticator to enroll Passkey 2.
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: key1, enabled: false })
      const { authenticatorId: key2 } = await attachVirtualAuthenticator(page, true, { cdp, transport: 'usb' })

      await page.getByRole('button', { name: 'Add passkey' }).click()
      await page.locator('#method-name').fill('Spare Key')
      const passInput = page.locator('#method-password')
      if (await passInput.isVisible()) {
        await passInput.fill(password)
      }
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.getByText('Spare Key', { exact: true }).waitFor({ state: 'visible' })

      // 3. Rename Passkey 2 and make it the default.
      await page.getByRole('button', { name: 'Rename Spare Key' }).click()
      const renameInput = page.locator('[role="dialog"] input[id^="name-"]')
      await renameInput.fill('Primary YubiKey')
      await page.getByRole('button', { name: 'Save' }).click()
      await page.getByText('Primary YubiKey', { exact: true }).waitFor({ state: 'visible' })

      await page.getByRole('button', { name: 'Make default' }).click()
      await page.getByText('Default', { exact: true }).waitFor({ state: 'visible' })

      // 4. Remove Passkey 1 ("Old MacBook") on the server while keeping it in Key 1's authenticator!
      await page.getByRole('button', { name: 'Remove Old MacBook' }).click()
      await page.locator('[role="dialog"] button', { hasText: 'Remove' }).click()
      await page.getByText('Old MacBook', { exact: true }).waitFor({ state: 'detached' })

      // 5. Sign out -> attempt passkey sign-in ONCE with stale deleted Key 1 -> must fail cleanly on /login!
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: key2, enabled: false })
      await signOut(page)
      await page.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })

      // Simulate a single user tap on deleted Key 1 (disable presence once POST /login/passkey is sent
      // so the virtual authenticator doesn't auto-tap any later prompt).
      const stalePost = page.waitForRequest(req => req.method() === 'POST' && new URL(req.url()).pathname === '/login/passkey')
      await clickWithPresence(page, cdp, key1, 'Sign in with a passkey')
      await stalePost
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: key1, enabled: false })

      await page.getByText('These credentials do not match our records.').waitFor({ state: 'visible', timeout: 15000 })
      expect(page.url()).toContain('/login')

      // 6. Two-tab /login race: open Tab B on /login while Tab A signs in with active Key 2 ->
      //    rotates session/CSRF -> Tab B clicks "Sign in with a passkey" and handles cleanly without hanging!
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: key1, enabled: false })
      const tabB = await context.newPage()
      tabB.on('pageerror', err => pageErrors.push(err.message))
      await tabB.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })

      await clickWithPresence(page, cdp, key2, 'Sign in with a passkey')
      await page.waitForURL('**/dashboard', { timeout: 15000 })
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      await tabB.getByRole('button', { name: 'Sign in with a passkey' }).click()
      await tabB.waitForFunction(() => {
        if (window.location.pathname.includes('/dashboard')) {
          return true
        }
        const btn = Array.from(document.querySelectorAll('button')).find(b => b.textContent?.includes('Sign in with a passkey'))

        return Boolean(btn && !btn.hasAttribute('disabled'))
      }, { timeout: 15000 })

      expect(pageErrors).toEqual([])
    } finally {
      await context.close()
    }
  })

  test('Remember me restores passkey session after session cookie loss, and trusted device skips 2FA on password login', async () => {
    const email = `e2e-rem-${crypto.randomUUID()}@example.test`
    const password = 'correct-horse-battery-staple'

    const context = await browser.newContext()
    const page = await context.newPage()
    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(err.message))
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page, true)

    try {
      await registerAndVerifyUser(page, email, password)
      await page.getByRole('button', { name: 'Add passkey' }).click()
      await page.locator('#method-name').fill('Remember Key')
      await page.locator('#method-password').fill(password)
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.getByText('Your recovery codes').waitFor({ state: 'visible' })

      // 1. Sign out, visit /login, check "Remember me", and sign in with passkey.
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false })
      await signOut(page)
      await page.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      await page.getByLabel('Remember me').click()
      await clickWithPresence(page, cdp, authenticatorId, 'Sign in with a passkey')
      await page.waitForURL('**/dashboard', { timeout: 15000 })

      // 2. Delete ONLY the session cookie (keeping remember_* cookie, simulating browser restart).
      const cookiesBefore = await context.cookies()
      const rememberCookie = cookiesBefore.find(c => c.name.startsWith('remember_'))
      expect(rememberCookie).toBeDefined()
      await context.clearCookies({ name: /session/i })

      // Reload /dashboard -> remember cookie seamlessly restores the session!
      await page.goto(`${uiUrl}/dashboard`, { waitUntil: 'networkidle' })
      expect(page.url()).toContain('/dashboard')
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      // 3. Sign out -> password login -> /login/challenge -> check "Don't ask again on this device" -> tap passkey.
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false })
      await signOut(page)
      await page.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      await page.locator('#email').fill(email)
      await page.locator('#password').fill(password)
      await page.getByRole('button', { name: 'Sign in', exact: true }).click()
      await page.waitForURL('**/login/challenge', { timeout: 15000 })
      await page.getByLabel("Don't ask again on this device").click()
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: true })
      if (page.url().includes('/login/challenge')) {
        await page.getByRole('button', { name: 'Use my passkey' }).click().catch(() => {})
      }
      await page.waitForURL('**/dashboard', { timeout: 15000 })

      // 4. Sign out -> password login again -> trusted device skips /login/challenge straight to /dashboard!
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false })
      await signOut(page)
      await page.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      await page.locator('#email').fill(email)
      await page.locator('#password').fill(password)
      await page.getByRole('button', { name: 'Sign in', exact: true }).click()
      await page.waitForURL('**/dashboard', { timeout: 15000 })
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      expect(pageErrors).toEqual([])
    } finally {
      await context.close()
    }
  })

  test('TOTP enrollment, "try another way" switch, recovery code login, locked recovery dialog, and cross-browser session revocation', async () => {
    const email = `e2e-totp-${crypto.randomUUID()}@example.test`
    const password = 'correct-horse-battery-staple'

    const contextA = await browser.newContext()
    const contextB = await browser.newContext()
    const pageA = await contextA.newPage()
    const pageB = await contextB.newPage()
    const pageErrors: string[] = []
    pageA.on('pageerror', err => pageErrors.push(err.message))
    pageB.on('pageerror', err => pageErrors.push(err.message))

    const { cdp: cdpA, authenticatorId: authA } = await attachVirtualAuthenticator(pageA, true)

    try {
      await registerAndVerifyUser(pageA, email, password)

      // 1. Enroll Passkey first and read the generated recovery codes from the real DOM.
      await pageA.getByRole('button', { name: 'Add passkey' }).click()
      await pageA.locator('#method-name').fill('Primary Passkey')
      await pageA.locator('#method-password').fill(password)
      await pageA.getByRole('button', { name: 'Continue' }).click()
      await pageA.getByText('Your recovery codes').waitFor({ state: 'visible' })
      const codeItems = pageA.locator('[aria-label="Recovery codes"] [role="listitem"]')
      await codeItems.first().waitFor({ state: 'visible' })
      const recoveryCodes = await codeItems.allTextContents()
      expect(recoveryCodes.length).toBeGreaterThanOrEqual(8)
      await pageA.getByRole('button', { name: "I've saved them" }).click()

      // 2. Enroll Authenticator app (TOTP) through the real QR/setup-key dialog + CodeInput.
      await pageA.getByRole('button', { name: 'Add authenticator app' }).click()
      await pageA.locator('#method-name').fill('1Password TOTP')
      const totpPassInput = pageA.locator('#method-password')
      if (await totpPassInput.isVisible()) {
        await totpPassInput.fill(password)
      }
      await pageA.getByRole('button', { name: 'Continue' }).click()
      const secret = await pageA.getByRole('textbox', { name: 'Setup key' }).inputValue()
      expect(secret.length).toBeGreaterThan(8)
      await pageA.getByRole('button', { name: 'Continue' }).click()

      // Enroll using the previous 30s window step (accepted within ±1 skew) so Context B can
      // legitimately authenticate with the current 30s step without hitting TOTP replay protection!
      const code = await totp(secret, Date.now() / 1000 - 30)
      const otpInput = pageA.getByLabel('Authenticator app code')
      await otpInput.click()
      await pageA.keyboard.type(code)
      await pageA.getByRole('button', { name: 'Confirm' }).click()
      await pageA.getByText('1Password TOTP', { exact: true }).waitFor({ state: 'visible' })

      // 3. Sign out -> password login -> /login/challenge -> "try another way" -> switch to TOTP, then Recovery codes!
      await cdpA.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: authA, enabled: false })
      await signOut(pageA)
      await pageA.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      await pageA.locator('#email').fill(email)
      await pageA.locator('#password').fill(password)
      await pageA.getByRole('button', { name: 'Sign in', exact: true }).click()
      await pageA.waitForURL('**/login/challenge', { timeout: 15000 })

      await pageA.getByRole('button', { name: 'try another way' }).click()
      await pageA.getByRole('button', { name: /1Password TOTP/ }).click()
      await pageA.getByLabel('Authenticator app code').waitFor({ state: 'visible' })

      await pageA.getByRole('button', { name: 'try another way' }).click()
      await pageA.getByRole('button', { name: /Recovery codes/ }).click()
      // Only the server knows whether spaces matter for this recovery code.
      const spaced = recoveryCodes[0]!.replace('-', ' ')
      await pageA.getByLabel('Recovery code').fill(spaced)
      const recoveryPost = pageA.waitForRequest(req => req.method() === 'POST' && new URL(req.url()).pathname === '/login/challenge/recovery')
      await pageA.getByRole('button', { name: 'Continue' }).click()
      expect((await recoveryPost).postDataJSON().code).toBe(spaced)
      await pageA.waitForURL('**/dashboard', { timeout: 15000 })

      // 4. Visit /settings/security -> warning shown -> regenerate recovery codes in locked dialog!
      await pageA.goto(`${uiUrl}/settings/security`, { waitUntil: 'networkidle' })
      await pageA.getByText("You've used a recovery code. Make a new set below.").waitFor({ state: 'visible' })

      await pageA.getByRole('button', { name: 'New codes' }).click()
      await pageA.getByRole('button', { name: 'Make new codes' }).click()
      await pageA.getByText('Save your recovery codes').waitFor({ state: 'visible' })

      // Locked dialog must NOT close on Escape so users don't lose newly generated codes!
      await pageA.keyboard.press('Escape')
      expect(await pageA.getByText('Save your recovery codes').isVisible()).toBe(true)

      await pageA.getByRole('button', { name: "I've saved them" }).click()
      await pageA.getByText('Save your recovery codes').waitFor({ state: 'detached' })
      await pageA.getByText("You've used a recovery code. Make a new set below.").waitFor({ state: 'detached' })

      // 5. Cross-browser session revocation: Context B signs in via password + TOTP on /login/challenge ->
      //    Context A completes /confirm passkey step-up, revokes Context B in /settings/sessions -> Context B bounced to /login!
      await pageB.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      await pageB.locator('#email').fill(email)
      await pageB.locator('#password').fill(password)
      await pageB.getByRole('button', { name: 'Sign in', exact: true }).click()
      await pageB.waitForURL('**/login/challenge', { timeout: 15000 })
      await pageB.getByRole('button', { name: 'try another way' }).click()
      await pageB.getByRole('button', { name: /1Password TOTP/ }).click()
      const loginTotp = pageB.getByLabel('Authenticator app code')
      await loginTotp.waitFor({ state: 'visible' })
      await loginTotp.click()
      await pageB.keyboard.type(await totp(secret, Date.now() / 1000))
      await pageB.getByRole('button', { name: 'Continue' }).click()
      await pageB.waitForURL('**/dashboard', { timeout: 15000 })
      await pageB.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      // Context A replaced the recovery code it signed in with, so visiting /settings/sessions
      // triggers a real /confirm passkey step-up -> complete it with Passkey A -> lands on /settings/sessions!
      await pageA.goto(`${uiUrl}/settings/sessions`, { waitUntil: 'networkidle' })
      expect(pageA.url()).toContain('/confirm')
      await cdpA.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: authA, enabled: true })
      if (pageA.url().includes('/confirm')) {
        await pageA.getByRole('button', { name: 'Use my passkey' }).click().catch(() => {})
      }
      await pageA.waitForURL('**/settings/sessions', { timeout: 15000 })

      const endOtherBtn = pageA.getByRole('button', { name: 'End', exact: true })
      await endOtherBtn.waitFor({ state: 'visible' })
      await endOtherBtn.click()
      await endOtherBtn.waitFor({ state: 'detached' })

      await pageB.goto(`${uiUrl}/dashboard`, { waitUntil: 'networkidle' })
      expect(pageB.url()).toContain('/login')

      expect(pageErrors).toEqual([])
    } finally {
      await contextA.close()
      await contextB.close()
    }
  })
})

/** Read the code Keyring emailed `email` (logged by MAIL_MAILER=log) after `sinceOffset`. */
async function waitForSignInCode(app: KitServer, email: string, sinceOffset: number): Promise<string> {
  const mail = await waitForMail(app, email, 'Your verification code', sinceOffset)
  const code = mail.match(/Your verification code is (\d+)/)?.[1]
  if (!code) {
    throw new Error(`No code in the email to ${email}: ${mail}`)
  }

  return code
}

async function typeCode(page: Page, code: string): Promise<void> {
  await page.getByLabel('Code from the email').click()
  await page.keyboard.type(code)
}

describe('Starter Kit login page with emailed sign-in codes', () => {
  test('password and emailed code side by side: wrong code, "Start again" without the stale error, a right code, and "Last used"', async () => {
    const email = `e2e-code-${crypto.randomUUID()}@example.test`
    const password = 'correct-horse-battery-staple'

    const context = await browser.newContext()
    const page = await context.newPage()
    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(err.message))

    try {
      // 1. Register and sign in with the password: no second factor is needed on this server.
      await registerAndVerifyUser(page, email, password, emailKit)
      await signOut(page)

      // 2. The login page offers both, and marks the password as the way this browser last signed in.
      await page.goto(`${emailKit.url}/login`, { waitUntil: 'networkidle' })
      const sendCode = page.getByRole('button', { name: /Email me a sign-in code/ })
      await page.locator('#password').waitFor({ state: 'visible' })
      await sendCode.waitFor({ state: 'visible' })
      await page.locator('label[for="password"]').locator('..').getByText('Last used').waitFor({ state: 'visible' })
      expect(await sendCode.getByText('Last used').count()).toBe(0)

      // 3. Send a code, then type a wrong one: the code form shows the error.
      let offset = logOffset(emailKit)
      await page.locator('#email').fill(email)
      await sendCode.click()
      await page.getByText('Enter the code we emailed you.').waitFor({ state: 'visible' })
      const firstCode = await waitForSignInCode(emailKit, email, offset)
      const wrongCode = firstCode.replace(/^\d/, d => String((Number(d) + 1) % 10))
      await typeCode(page, wrongCode)
      await page.getByRole('button', { name: 'Sign in', exact: true }).click()
      const wrongCodeError = page.getByText('These credentials do not match our records.')
      await wrongCodeError.waitFor({ state: 'visible' })

      // 4. "Start again" goes back to the address and the other ways in, without the wrong code's error.
      await page.getByText('Didn’t get it, or want another way in?').waitFor({ state: 'visible' })
      await page.getByRole('button', { name: 'Start again' }).click()
      await sendCode.waitFor({ state: 'visible' })
      await page.locator('#password').waitFor({ state: 'visible' })
      expect(await wrongCodeError.count()).toBe(0)

      // 5. Send another code and sign in with it.
      offset = logOffset(emailKit)
      await page.locator('#email').fill(email)
      await sendCode.click()
      await page.getByText('Enter the code we emailed you.').waitFor({ state: 'visible' })
      await typeCode(page, await waitForSignInCode(emailKit, email, offset))
      await page.getByRole('button', { name: 'Sign in', exact: true }).click()
      await page.waitForURL('**/dashboard', { timeout: 15000 })
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      // 6. Now the emailed code is the one marked "Last used".
      await signOut(page)
      await page.goto(`${emailKit.url}/login`, { waitUntil: 'networkidle' })
      await sendCode.getByText('Last used').waitFor({ state: 'visible' })
      expect(await page.locator('label[for="password"]').locator('..').getByText('Last used').count()).toBe(0)

      expect(pageErrors).toEqual([])
    } finally {
      await context.close()
    }
  })

  test('with no password: register with a name and an address, then sign in with an emailed code', async () => {
    const email = `e2e-nopw-${crypto.randomUUID()}@example.test`
    const unknown = `e2e-nobody-${crypto.randomUUID()}@example.test`

    const context = await browser.newContext()
    const page = await context.newPage()
    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(err.message))

    try {
      // 1. Registering asks for no password -> lands on /login.
      let offset = logOffset(passwordlessKit)
      await page.goto(`${passwordlessKit.url}/register`, { waitUntil: 'networkidle' })
      await page.getByLabel('Name').fill('Taylor Otwell')
      await page.getByLabel('Email address').fill(email)
      expect(await page.locator('#password').count()).toBe(0)
      expect(await page.locator('#password_confirmation').count()).toBe(0)
      const autofillOptions = waitForAutofillOptions(page)
      await page.getByRole('button', { name: 'Create account' }).click()
      await page.waitForURL('**/login')
      await autofillOptions

      // 2. Follow the emailed verification link: the first sign in from this browser verifies the address.
      await page.goto(await waitForVerificationLink(email, offset, passwordlessKit), { waitUntil: 'networkidle' })
      await page.waitForURL('**/login')

      // 3. No password field and no password "Sign in": sending the code is the form's own button.
      await page.locator('#email').waitFor({ state: 'visible' })
      expect(await page.locator('#password').count()).toBe(0)
      expect(await page.getByRole('button', { name: 'Sign in', exact: true }).count()).toBe(0)
      expect(await page.getByRole('button', { name: 'Email me a sign-in code' }).getAttribute('type')).toBe('submit')

      // 4. Enter on an address with no account answers as for any other, with no email. Then a code
      //    for the new account: once it's logged, the unknown address's would have been too.
      offset = logOffset(passwordlessKit)
      await page.locator('#email').fill(unknown)
      await page.locator('#email').press('Enter')
      await page.getByText('Enter the code we emailed you.').waitFor({ state: 'visible' })
      await page.getByRole('button', { name: 'Start again' }).click()
      await page.locator('#email').fill(email)
      await page.locator('#email').press('Enter')
      await page.getByText('Enter the code we emailed you.').waitFor({ state: 'visible' })
      const code = await waitForSignInCode(passwordlessKit, email, offset)
      expect(readFileSync(passwordlessKit.log, 'utf8').slice(offset)).not.toContain(unknown)

      // 5. The code signs in.
      await typeCode(page, code)
      await page.getByRole('button', { name: 'Sign in', exact: true }).click()
      await page.waitForURL('**/dashboard', { timeout: 15000 })
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      // 6. The settings have no password page.
      await page.goto(`${passwordlessKit.url}/settings/profile`, { waitUntil: 'networkidle' })
      await page.getByRole('link', { name: 'Profile', exact: true }).waitFor({ state: 'visible' })
      expect(await page.getByRole('link', { name: 'Password', exact: true }).count()).toBe(0)

      expect(pageErrors).toEqual([])
    } finally {
      await context.close()
    }
  })
})

describe('Starter Kit account freeze', () => {
  test('confirm rename, recovery-code replacement, and removal with an established passkey', async () => {
    const dbPath = process.env.KEYRING_UI_FREEZE_DB
    if (!dbPath) {
      throw new Error('KEYRING_UI_FREEZE_DB must be set (run via e2e/bin/run-e2e-ui).')
    }

    const password = 'correct-horse-battery-staple'

    /**
     * Register a fresh user, enroll an "Established Key" passkey, backdate it
     * (and its recovery codes) 10 days in SQLite, optionally insert a
     * `recent-change` freeze row, and sign back in with that passkey so it
     * predates the session and can confirm frozen changes.
     */
    async function setupEstablishedPasskeyUser(freezeViaSignInChanges: boolean) {
      const email = `e2e-freeze-${crypto.randomUUID()}@example.test`
      const context = await browser.newContext()
      const page = await context.newPage()
      const pageErrors: string[] = []
      page.on('pageerror', err => pageErrors.push(err.message))
      const { cdp, authenticatorId: key1 } = await attachVirtualAuthenticator(page, true)

      await registerAndVerifyUser(page, email, password, freezeKit)
      await page.getByRole('button', { name: 'Add passkey' }).click()
      await page.locator('#method-name').fill('Established Key')
      await page.locator('#method-password').fill(password)
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.getByText('Your recovery codes').waitFor({ state: 'visible' })
      await page.getByRole('button', { name: "I've saved them" }).click()
      await page.getByText('Established Key', { exact: true }).waitFor({ state: 'visible' })

      const tenDaysAgo = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString().replace('T', ' ').slice(0, 19)
      const now = new Date().toISOString().replace('T', ' ').slice(0, 19)
      const db = new Database(dbPath)
      try {
        const user = db.query('SELECT id FROM users WHERE email = ?').get(email) as { id: number } | null
        if (!user) {
          throw new Error(`User ${email} not found in ${dbPath}`)
        }
        const row = db.query('SELECT authenticatable_type FROM keyring_authenticators WHERE authenticatable_id = ? LIMIT 1')
          .get(user.id) as { authenticatable_type: string } | null
        db.query('UPDATE keyring_authenticators SET created_at = ?, confirmed_at = ?, updated_at = ? WHERE authenticatable_id = ?')
          .run(tenDaysAgo, tenDaysAgo, tenDaysAgo, user.id)
        if (freezeViaSignInChanges && row) {
          const changeId = crypto.randomUUID().replaceAll('-', '').slice(0, 26)
          db.query(
            'INSERT INTO keyring_sign_in_changes (id, authenticatable_type, authenticatable_id, changed_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
          ).run(changeId, row.authenticatable_type, user.id, now, now, now)
        }
      } finally {
        db.close()
      }

      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: key1, enabled: false })
      await signOut(page)
      await page.goto(`${freezeKit.url}/login`, { waitUntil: 'networkidle' })
      await clickWithPresence(page, cdp, key1, 'Sign in with a passkey')
      await page.waitForURL('**/dashboard', { timeout: 15000 })
      await page.goto(`${freezeKit.url}/settings/security`, { waitUntil: 'networkidle' })

      return { context, page, cdp, key1, pageErrors }
    }

    // 1. Real UI new-authenticator freeze + frozen Rename via "Confirm with your passkey".
    {
      const { context, page, cdp, key1, pageErrors } = await setupEstablishedPasskeyUser(false)
      try {
        await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: key1, enabled: false })
        const { authenticatorId: key2 } = await attachVirtualAuthenticator(page, true, { cdp, transport: 'usb' })
        await page.getByRole('button', { name: 'Add passkey' }).click()
        await page.locator('#method-name').fill('New Key')
        await page.getByRole('button', { name: 'Continue' }).click()
        await page.getByText('New Key', { exact: true }).waitFor({ state: 'visible' })

        await page.getByText('Changes are paused').waitFor({ state: 'visible' })
        await page.getByText('Frozen', { exact: true }).first().waitFor({ state: 'visible' })

        await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: key2, enabled: false })
        await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: key1, enabled: true })

        await page.getByRole('button', { name: 'Rename Established Key' }).click()
        await page.locator('[role="dialog"] input[id^="name-"]').fill('Confirmed Key')
        await page.locator('[role="dialog"]').getByRole('button', { name: 'Save' }).click()
        await page.locator('[role="dialog"]').getByText('Confirm with an established sign-in method').waitFor({ state: 'visible' })
        await page.locator('[role="dialog"]').getByRole('button', { name: 'Confirm with your passkey' }).click()
        await page.getByText('Confirmed Key', { exact: true }).waitFor({ state: 'visible' })

        expect(pageErrors).toEqual([])
      } finally {
        await context.close()
      }
    }

    // 2. Frozen Recovery-code replacement via "Confirm with your passkey".
    {
      const { context, page, cdp, key1, pageErrors } = await setupEstablishedPasskeyUser(true)
      try {
        await page.getByText('Changes are paused').waitFor({ state: 'visible' })
        await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: key1, enabled: true })

        await page.getByRole('button', { name: 'New codes' }).click()
        await page.locator('[role="dialog"]').getByRole('button', { name: 'Make new codes' }).click()
        await page.locator('[role="dialog"]').getByText('Confirm with an established sign-in method').waitFor({ state: 'visible' })
        await page.locator('[role="dialog"]').getByRole('button', { name: 'Confirm with your passkey' }).click()
        await page.locator('[role="dialog"]').getByText('Save your recovery codes').waitFor({ state: 'visible' })
        await page.locator('[role="dialog"]').getByRole('button', { name: "I've saved them" }).click()
        await page.locator('[role="dialog"]').waitFor({ state: 'detached' })

        expect(pageErrors).toEqual([])
      } finally {
        await context.close()
      }
    }

    // 3. Frozen Removal (with password for the last second factor) via "Confirm with your passkey".
    {
      const { context, page, cdp, key1, pageErrors } = await setupEstablishedPasskeyUser(true)
      try {
        await page.getByText('Changes are paused').waitFor({ state: 'visible' })
        await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: key1, enabled: true })

        await page.getByRole('button', { name: 'Remove Established Key' }).click()
        await page.locator('[role="dialog"] input[type="password"]').fill(password)
        await page.locator('[role="dialog"]').getByRole('button', { name: 'Remove' }).click()
        await page.locator('[role="dialog"]').getByText('Confirm with an established sign-in method').waitFor({ state: 'visible' })
        await page.locator('[role="dialog"]').getByRole('button', { name: 'Confirm with your passkey' }).click()
        await page.getByText('Established Key', { exact: true }).waitFor({ state: 'detached' })

        expect(pageErrors).toEqual([])
      } finally {
        await context.close()
      }
    }
  })
})
