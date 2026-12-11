import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { chromium, type Browser, type CDPSession, type Page } from 'playwright-core'

const uiUrl = process.env.KEYRING_UI_URL
const logPath = process.env.KEYRING_UI_LOG

if (!uiUrl || !logPath) {
  throw new Error('KEYRING_UI_URL and KEYRING_UI_LOG must be set (run via e2e/bin/run-e2e-ui).')
}

let browser: Browser

async function attachVirtualAuthenticator(page: Page, automaticPresenceSimulation = true): Promise<{ cdp: CDPSession, authenticatorId: string }> {
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation,
    },
  })

  return { cdp, authenticatorId }
}

async function waitForVerificationLink(email: string, sinceOffset: number): Promise<string> {
  const origin = new URL(uiUrl!).origin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const pattern = new RegExp(`${origin}/email/verify/[^\\s"'<>\\])\\\\]+`, 'g')

  for (let attempt = 0; attempt < 60; attempt++) {
    const content = readFileSync(logPath!, 'utf8').slice(sinceOffset)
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

async function registerAndVerifyUser(page: Page, email: string, password: string): Promise<void> {
  const logOffset = readFileSync(logPath!, 'utf8').length

  // 1. Register -> lands on /login without leaking whether the address existed.
  await page.goto(`${uiUrl}/register`, { waitUntil: 'networkidle' })
  await page.getByLabel('Name').fill('Taylor Otwell')
  await page.getByLabel('Email address').fill(email)
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByLabel('Confirm password').fill(password)
  await page.getByRole('button', { name: 'Create account' }).click()
  await page.waitForURL('**/login')

  // 2. Follow the emailed verification link -> Keyring parks the link in the session and redirects to /login.
  const verifyUrl = await waitForVerificationLink(email, logOffset)
  await page.goto(verifyUrl, { waitUntil: 'networkidle' })
  await page.waitForURL('**/login')

  // Verify /login DOM hardening: autocomplete="username webauthn" and NO autofocus.
  const emailInput = page.locator('#email')
  expect(await emailInput.getAttribute('autocomplete')).toBe('username webauthn')
  expect(await emailInput.getAttribute('autofocus')).toBeNull()

  // 3. Sign in -> Keyring verifies the address from the followed link and REQUIRE_SECOND_FACTOR
  //    routes straight to /settings/security.
  await emailInput.fill(email)
  await page.locator('#password').fill(password)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await page.waitForURL('**/settings/security')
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

describe('Starter Kit React 19 + Inertia real-browser UI E2E', () => {
  test('full real UI flow: register, verify email, forced passkey enrollment, recovery codes, passkey-only login, and password + 2FA passkey challenge', async () => {
    const email = `e2e-${crypto.randomUUID()}@example.test`
    const password = 'correct-horse-battery-staple'

    const context = await browser.newContext()
    const page = await context.newPage()
    const consoleErrors: string[] = []
    page.on('pageerror', err => consoleErrors.push(err.message))
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page, true)

    try {
      // 1. Register, sign in, and verify email through the real Inertia pages -> lands on /settings/security.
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

      // 3. Real Chromium Conditional UI (mediation: 'conditional') autofill on /login!
      //    With automaticPresenceSimulation=true, visiting /login auto-completes conditional autofill -> /dashboard!
      await signOut(page)
      await page.goto(`${uiUrl}/login`, { waitUntil: 'domcontentloaded' })
      await page.waitForURL('**/dashboard', { timeout: 15000 })
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      // 4. Explicit "Sign in with a passkey" button click on /login (pause autofill presence until click).
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false })
      await signOut(page)
      await page.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      await page.getByRole('button', { name: 'Sign in with a passkey' }).click()
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: true })
      await page.waitForURL('**/dashboard', { timeout: 15000 })
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      // 5. Password sign-in -> /login/challenge -> SecurityKey React component 2FA passkey -> /dashboard!
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false })
      await signOut(page)
      await page.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      await page.locator('#email').fill(email)
      await page.locator('#password').fill(password)
      await page.getByRole('button', { name: 'Sign in', exact: true }).click()
      await page.waitForURL('**/login/challenge', { timeout: 15000 })
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: true })
      await page.waitForURL('**/dashboard', { timeout: 15000 })
      await page.getByText(`You're signed in as ${email}`).waitFor({ state: 'visible' })

      expect(consoleErrors).toEqual([])
    } finally {
      await context.close()
    }
  })

  test('real /login React page with 1Password-style ignored AbortSignal on conditional UI signs in immediately with zero ghost prompts', async () => {
    const email = `e2e-1p-${crypto.randomUUID()}@example.test`
    const password = 'correct-horse-battery-staple'

    const context = await browser.newContext()
    const page = await context.newPage()
    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(err.message))
    await attachVirtualAuthenticator(page, true)

    try {
      // Onboard user & enroll a real passkey first.
      await registerAndVerifyUser(page, email, password)
      await page.getByRole('button', { name: 'Add passkey' }).click()
      await page.locator('#method-name').fill('1Password Mac')
      await page.locator('#method-password').fill(password)
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.getByText('Your recovery codes').waitFor({ state: 'visible' })
      await signOut(page)

      // Inject 1Password's conditional-UI wrapper before visiting /login.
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
            // Deliberately ignore options.signal as 1Password does.
            await hold
            throw new DOMException('Extension timeout', 'NotAllowedError')
          }

          return realGet(options)
        }) as any
      })

      await page.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      // Wait for React usePasskeyLogin({ autofill: true }) to arm conditional UI.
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

  test('closing AddSignInMethod dialog mid-WebAuthn ceremony aborts cleanly and allows reopening', async () => {
    const email = `e2e-dialog-${crypto.randomUUID()}@example.test`
    const password = 'correct-horse-battery-staple'

    const context = await browser.newContext()
    const page = await context.newPage()
    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(err.message))
    await attachVirtualAuthenticator(page, true)

    try {
      await registerAndVerifyUser(page, email, password)

      // Intercept the first navigator.credentials.create() to stay open until aborted,
      // then delegate the second call to the real Chromium CDP virtual authenticator.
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

      // 1. Open dialog, start passkey enrollment, wait until createCredential is active, then press Escape.
      await page.getByRole('button', { name: 'Add passkey' }).click()
      await page.locator('#method-name').fill('Aborted Key')
      await page.locator('#method-password').fill(password)
      await page.getByRole('button', { name: 'Continue' }).click()

      await page.waitForFunction(() => (window as any).__createStarted === 1)
      await page.keyboard.press('Escape')
      await page.waitForFunction(() => (window as any).__createAborted === 1)

      // 2. Reopen dialog and enroll for real -> succeeds cleanly!
      await page.getByRole('button', { name: 'Add passkey' }).click()
      await page.locator('#method-name').fill('Completed Key')
      await page.locator('#method-password').fill(password)
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.getByText('Your recovery codes').waitFor({ state: 'visible' })

      expect(pageErrors).toEqual([])
    } finally {
      await context.close()
    }
  })

  test('submitting password on /login while conditional autofill is armed cross-disables passkey button and fires zero stray passkey POSTs', async () => {
    const email = `e2e-pwd-${crypto.randomUUID()}@example.test`
    const password = 'correct-horse-battery-staple'

    const context = await browser.newContext()
    const page = await context.newPage()
    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(err.message))
    const { cdp, authenticatorId } = await attachVirtualAuthenticator(page, true)

    try {
      await registerAndVerifyUser(page, email, password)
      await page.getByRole('button', { name: 'Add passkey' }).click()
      await page.locator('#method-name').fill('Autofill Race Key')
      await page.locator('#method-password').fill(password)
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.getByText('Your recovery codes').waitFor({ state: 'visible' })
      await signOut(page)

      // Keep conditional autofill armed but waiting on user presence while typing password.
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: false })

      let strayPasskeyPosts = 0
      page.on('request', (req) => {
        if (req.method() === 'POST' && new URL(req.url()).pathname === '/login/passkey') {
          strayPasskeyPosts++
        }
      })

      await page.goto(`${uiUrl}/login`, { waitUntil: 'networkidle' })
      await page.locator('#email').fill(email)
      await page.locator('#password').fill(password)
      await page.getByRole('button', { name: 'Sign in', exact: true }).click()
      await page.waitForURL('**/login/challenge', { timeout: 15000 })
      // Now tap the passkey on /login/challenge -> lands on /dashboard with ZERO stray /login/passkey POSTs!
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: true })
      await page.waitForURL('**/dashboard', { timeout: 15000 })

      expect(strayPasskeyPosts).toBe(0)
      expect(pageErrors).toEqual([])
    } finally {
      await context.close()
    }
  })
})
