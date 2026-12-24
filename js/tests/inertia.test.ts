import { afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { errorMessage, isAbort, keyPrompt, passkeyCredential, passkeyLogin, signInWith } from '../src/inertia'
import { cancelled, fakeBrowser, tick } from './hooks'

// The browser and Inertia's router, as the stand-ins in hooks.ts.
let browser: ReturnType<typeof fakeBrowser>

const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))
const challenge = { challenge: { options: {} } } as any

beforeEach(() => {
  browser = fakeBrowser()
})

afterEach(() => {
  browser.restore()
})

describe('isAbort', () => {
  test('counts a closed prompt and a replaced request, but not real failures', () => {
    expect(isAbort(new DOMException('', 'AbortError'))).toBe(true)
    expect(isAbort(cancelled())).toBe(true)
    expect(isAbort(new DOMException('', 'InvalidStateError'))).toBe(false)
    expect(isAbort(new Error('nope'))).toBe(false)
  })
})

describe('errorMessage', () => {
  test('reads an Error\'s message, a plain object\'s string message, or the value itself', () => {
    expect(errorMessage(new Error('Broke'))).toBe('Broke')
    expect(errorMessage({ name: 'NotAllowedError', message: 'The document is not focused.' })).toBe('The document is not focused.')
    expect(errorMessage({ message: 42 })).toBe('[object Object]')
    expect(errorMessage('plain')).toBe('plain')
    expect(errorMessage(null)).toBe('null')
  })
})

describe('keyPrompt', () => {
  test('replaces a prompt that is still open', async () => {
    const prompt = keyPrompt()

    const first = prompt(challenge)
    const second = prompt(challenge)
    expect(browser.prompts[0].signal?.aborted).toBe(true)

    // The new prompt opens once the browser has let go of the old one.
    await tick()
    browser.prompts[1].resolve({ id: 'key' })

    expect(await first).toBeNull()
    expect(await second).toEqual({ id: 'key' })
  })

  test('waits for the browser to let go of the prompt it replaces', async () => {
    browser.letsGoAfter = 10
    const prompt = keyPrompt()

    const first = prompt(challenge)
    const second = prompt(challenge)
    await wait(30)

    expect(browser.refused).toBe(0)
    expect(browser.prompts).toHaveLength(2)

    browser.prompts[1].resolve({ id: 'key' })

    expect(await first).toBeNull()
    expect(await second).toEqual({ id: 'key' })
  })

  test('only prompts for the newest of several calls made while it waits', async () => {
    browser.letsGoAfter = 10
    const prompt = keyPrompt()

    const first = prompt(challenge)
    const second = prompt(challenge)
    const third = prompt(challenge)
    await wait(30)

    expect(browser.refused).toBe(0)
    expect(browser.prompts).toHaveLength(2)

    browser.prompts[1].resolve({ id: 'key' })

    expect(await first).toBeNull()
    expect(await second).toBeNull()
    expect(await third).toEqual({ id: 'key' })
  })

  test('resolves to null when the user closes the prompt, and throws real failures', async () => {
    const prompt = keyPrompt()

    const closed = prompt(challenge)
    browser.prompts[0].reject(cancelled())
    expect(await closed).toBeNull()

    const failed = prompt(challenge)
    browser.prompts[1].reject(new DOMException('Bad key', 'InvalidStateError'))
    await expect(failed).rejects.toThrow('Bad key')
  })
})

describe('passkeyLogin', () => {
  test('prompts with the options the server sends under "options"', async () => {
    const login = passkeyLogin({}, () => {})

    login.signIn()
    await tick()

    expect(browser.requested).toEqual(['/login/passkey/options'])
    expect(browser.prompts[0].options).toEqual({ challenge: 'login' })
    login.stop()
  })

  test('does not start autofill once stopped, even if support is still being checked', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})

    const started = login.start()
    login.stop()
    await started
    await tick()

    expect(browser.prompts).toHaveLength(0)
  })

  test('does not prompt when the request is aborted while the options are on their way', async () => {
    const controller = new AbortController()

    const settled = passkeyCredential('passkey', { signal: controller.signal }).then(() => 'resolved', (error: DOMException) => error.name)
    controller.abort()
    await tick()

    expect(browser.requested).toEqual(['/login/passkey/options'])
    expect(browser.prompts).toHaveLength(0)
    expect(await Promise.race([settled, tick().then(() => 'still waiting')])).toBe('AbortError')
  })

  test('does not offer autofill again after the button is used, until started again', async () => {
    const states: Array<{ processing: boolean, error: string | null }> = []
    const login = passkeyLogin({ autofill: true }, state => states.push(state))

    await login.start()
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true])

    // Cancelled: no error, and no autofill (1Password can turn it into a sheet).
    login.signIn()
    await tick()
    expect(browser.prompts[0].signal?.aborted).toBe(true)

    browser.prompts[1].reject(cancelled())
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false])
    expect(states.at(-1)).toEqual({ processing: false, error: null })

    // A real failure shows its error, and still no autofill.
    login.signIn()
    await tick()
    browser.prompts[2].reject(new DOMException('Bad key', 'InvalidStateError'))
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false, false])
    expect(states.at(-1)).toEqual({ processing: false, error: 'Bad key' })

    // A remount is a fresh page.
    login.stop()
    await login.start()
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false, false, true])
    login.stop()
  })

  test('does not start autofill over the button when it is pressed while support is still being checked', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})

    const started = login.start()
    login.signIn()
    await started
    await tick()
    await tick()

    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([false])
    expect(browser.prompts[0].signal?.aborted).toBe(false)
    login.stop()
  })

  test('offers autofill again on a bfcache restore after the button was used', async () => {
    const listeners = new Map<string, Set<(event: any) => void>>()
    const origAdd = window.addEventListener
    const origRemove = window.removeEventListener
    window.addEventListener = ((type: string, fn: any) => {
      listeners.set(type, (listeners.get(type) ?? new Set()).add(fn))
    }) as any
    window.removeEventListener = ((type: string, fn: any) => {
      listeners.get(type)?.delete(fn)
    }) as any

    const login = passkeyLogin({ autofill: true }, () => {})
    try {
      await login.start()
      await tick()
      login.signIn()
      await tick()
      browser.prompts[1].reject(cancelled())
      await tick()
      expect(browser.prompts).toHaveLength(2)

      listeners.get('pagehide')?.forEach(fn => fn({}))
      listeners.get('pageshow')?.forEach(fn => fn({ persisted: true }))
      await tick()
      expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false, true])
    } finally {
      login.stop()
      window.addEventListener = origAdd
      window.removeEventListener = origRemove
    }
  })

  test('waits for the browser to let go of autofill before the button asks', async () => {
    browser.letsGoAfter = 10
    const states: Array<{ processing: boolean, error: string | null }> = []
    const login = passkeyLogin({ autofill: true }, state => states.push(state))

    await login.start()
    await tick()

    login.signIn()
    await wait(30)

    expect(browser.refused).toBe(0)
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false])
    expect(states.at(-1)).toEqual({ processing: true, error: null })

    browser.prompts[1].resolve({ id: 'passkey' })
    await tick()

    expect(browser.visits.map(visit => visit.method)).toEqual(['post'])
    login.stop()
  })

  test('drops a passkey autofill hands over just as the button takes over', async () => {
    browser.letsGoAfter = 10
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    // The browser picks a passkey from autofill before it lets go of the request.
    login.signIn()
    browser.prompts[0].resolve({ id: 'autofill' })
    await tick()
    await tick()

    expect(browser.visits).toHaveLength(0)
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false])

    browser.prompts[1].resolve({ id: 'button' })
    await tick()

    expect(browser.visits.map(visit => visit.method)).toEqual(['post'])
    login.stop()
  })

  test('shows the server error, without autofill again, when a passkey from the button is refused', async () => {
    const states: Array<{ processing: boolean, error: string | null }> = []
    const login = passkeyLogin({ autofill: true }, state => states.push(state))
    await login.start()
    await tick()

    login.signIn()
    await tick()
    browser.prompts[1].resolve({ id: 'passkey' })
    await tick()

    browser.visits[0].options.onError({ credential: 'That passkey is not recognised.' })
    browser.visits[0].options.onFinish()
    await tick()

    expect(states.at(-1)).toEqual({ processing: false, error: 'That passkey is not recognised.' })
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false])
    login.stop()
  })

  test('shows the server error and offers autofill again when a passkey from autofill is refused', async () => {
    const states: Array<{ processing: boolean, error: string | null }> = []
    const login = passkeyLogin({ autofill: true }, state => states.push(state))
    await login.start()
    await tick()

    browser.prompts[0].resolve({ id: 'stale' })
    await tick()

    browser.visits[0].options.onError({ credential: 'That passkey is not recognised.' })
    browser.visits[0].options.onFinish()
    await tick()

    expect(states.at(-1)).toEqual({ processing: false, error: 'That passkey is not recognised.' })
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true])
    login.stop()
  })

  test('keeps quiet when autofill fails on its own', async () => {
    const states: Array<{ processing: boolean, error: string | null }> = []
    const login = passkeyLogin({ autofill: true }, state => states.push(state))
    await login.start()
    await tick()

    browser.prompts[0].reject(cancelled())
    await tick()

    expect(browser.prompts).toHaveLength(1)
    expect(states.every(state => state.error === null)).toBe(true)
  })

  test('ignores a refused autofill sign in once an explicit one has taken over', async () => {
    const states: Array<{ processing: boolean, error: string | null }> = []
    const login = passkeyLogin({ autofill: true }, state => states.push(state))
    await login.start()
    await tick()

    // Autofill picks a passkey; while it's being checked, the user clicks the button.
    browser.prompts[0].resolve({ id: 'autofill' })
    await tick()
    login.signIn()
    await tick()

    browser.visits[0].options.onError({ credential: 'Refused.' })
    browser.visits[0].options.onFinish()

    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false])
    expect(browser.prompts[1].signal?.aborted).toBe(false)
    expect(states.at(-1)).toEqual({ processing: true, error: null })
    login.stop()
  })

  test('does not stall or fire a ghost modal when an extension ignores AbortSignal on conditional autofill', async () => {
    const states: Array<{ processing: boolean, error: string | null }> = []
    const login = passkeyLogin({ autofill: true }, state => states.push(state))

    // Simulate a 1Password-like extension whose conditional prompt ignores abort.
    const originalGet = navigator.credentials.get
    let resolveHanging!: (value: any) => void
    let callCount = 0
    navigator.credentials.get = (async (options: any) => {
      callCount++
      if (callCount === 1) {
        return new Promise((resolve) => {
          resolveHanging = resolve
        })
      }

      return originalGet(options)
    }) as any

    try {
      await login.start()
      await tick()
      expect(callCount).toBe(1)

      // Clicking the explicit button proceeds after the brief settle grace window
      // instead of hanging until the extension times out 30s later.
      login.signIn()
      await wait(180)
      expect(callCount).toBe(2)

      // When the ignored conditional prompt eventually resolves, it is dropped cleanly.
      resolveHanging(new (PublicKeyCredential as any)({ id: 'stale-extension' }))
      await tick()
      expect(browser.visits).toHaveLength(0)

      browser.prompts[0].resolve({ id: 'explicit-passkey' })
      await tick()
      expect(browser.visits).toHaveLength(1)
      expect(browser.visits[0].data.credential).toEqual({ id: 'explicit-passkey' })
    } finally {
      resolveHanging?.(null)
      login.stop()
      navigator.credentials.get = originalGet
    }
  })

  test('does not submit if an un-aborted extension resolves after stop()', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    const originalGet = navigator.credentials.get
    let resolveHanging!: (value: any) => void
    navigator.credentials.get = (() => new Promise((resolve) => {
      resolveHanging = resolve
    })) as any

    try {
      await login.start()
      await tick()
      login.stop()

      resolveHanging(new (PublicKeyCredential as any)({ id: 'after-stop' }))
      await tick()

      expect(browser.visits).toHaveLength(0)
    } finally {
      resolveHanging?.(null)
      login.stop()
      navigator.credentials.get = originalGet
    }
  })

  test('handles pagehide and bfcache pageshow persistence', async () => {
    const listeners = new Map<string, Set<(event: any) => void>>()
    const origAdd = window.addEventListener
    const origRemove = window.removeEventListener
    window.addEventListener = ((type: string, fn: any) => {
      if (!listeners.has(type)) {
        listeners.set(type, new Set())
      }
      listeners.get(type)!.add(fn)
    }) as any
    window.removeEventListener = ((type: string, fn: any) => {
      listeners.get(type)?.delete(fn)
    }) as any

    const login = passkeyLogin({ autofill: true }, () => {})
    try {
      await login.start()
      await tick()
      expect(browser.prompts).toHaveLength(1)

      listeners.get('pagehide')?.forEach(fn => fn({}))
      expect(browser.prompts[0].signal?.aborted).toBe(true)

      listeners.get('pageshow')?.forEach(fn => fn({ persisted: true }))
      await tick()
      expect(browser.prompts).toHaveLength(2)
      expect(browser.prompts[1].autofill).toBe(true)
    } finally {
      login.stop()
      window.addEventListener = origAdd
      window.removeEventListener = origRemove
    }
  })

  test('handles Inertia HTTP exceptions (419/429/500), network errors, array errors, and cancels', async () => {
    const states: Array<{ processing: boolean, error: string | null }> = []
    const login = passkeyLogin({ autofill: true }, state => states.push(state))
    await login.start()
    await tick()

    // 419 session expired: shows a clear message.
    login.signIn()
    await tick()
    browser.prompts[1].resolve({ id: 'p1' })
    await tick()
    expect(browser.visits[0].options.onHttpException({ status: 419 })).toBe(false)
    browser.visits[0].options.onFinish()
    await tick()
    expect(states.at(-1)?.error).toContain('session expired')
    expect(browser.prompts).toHaveLength(2)

    // 429 rate limited: shows a clear message.
    login.signIn()
    await tick()
    browser.prompts[2].resolve({ id: 'p2' })
    await tick()
    expect(browser.visits[1].options.onHttpException({ status: 429 })).toBe(false)
    browser.visits[1].options.onFinish()
    await tick()
    expect(states.at(-1)?.error).toContain('Too many')
    expect(browser.prompts).toHaveLength(3)

    // 500 server error: shows the generic message; no autofill after the button.
    login.signIn()
    await tick()
    browser.prompts[3].resolve({ id: 'p3' })
    await tick()
    expect(browser.visits[2].options.onHttpException({ status: 500 })).toBe(false)
    browser.visits[2].options.onFinish()
    await tick()
    expect(states.at(-1)?.error).toBe('Sign-in failed. Please try again.')
    expect(browser.prompts).toHaveLength(4)

    login.signIn()
    await tick()
    browser.prompts[4].resolve({ id: 'p4' })
    await tick()
    browser.visits[3].options.onNetworkError()
    browser.visits[3].options.onFinish()
    await tick()
    expect(states.at(-1)?.error).toContain('Could not reach')

    login.signIn()
    await tick()
    browser.prompts[5].resolve({ id: 'p5' })
    await tick()
    browser.visits[4].options.onError({ credential: ['Array error.'] })
    browser.visits[4].options.onCancel()
    browser.visits[4].options.onFinish()
    await tick()
    expect(states.at(-1)?.error).toBeNull()

    login.stop()
  })
})

describe('passkeyLogin re-arming autofill on focus', () => {
  // The window's and document's listeners, kept by hand so a test can fire
  // focus and visibilitychange, and see what start() and stop() leave behind.
  let listeners: Map<string, Set<(event: any) => void>>
  let restoreListeners: () => void
  // What document.hasFocus() answers.
  let focused: boolean

  beforeEach(() => {
    listeners = new Map()
    const add = (type: string, fn: any) => {
      listeners.set(type, (listeners.get(type) ?? new Set()).add(fn))
    }
    const remove = (type: string, fn: any) => {
      listeners.get(type)?.delete(fn)
    }
    const origAdd = window.addEventListener
    const origRemove = window.removeEventListener
    window.addEventListener = add as any
    window.removeEventListener = remove as any
    focused = true
    Object.assign(document, { visibilityState: 'visible', hasFocus: () => focused, addEventListener: add, removeEventListener: remove })

    restoreListeners = () => {
      window.addEventListener = origAdd
      window.removeEventListener = origRemove
    }
  })

  afterEach(() => {
    restoreListeners()
  })

  const fire = (type: string) => listeners.get(type)?.forEach(fn => fn({}))
  // WebKit's rejection of autofill in a document without focus.
  const notFocused = () => new DOMException('The document is not focused.', 'NotAllowedError')

  // Switching to another tab, and back, as a browser reports it.
  function leave() {
    focused = false
    fire('blur')
    Object.assign(document, { visibilityState: 'hidden' })
    fire('visibilitychange')
  }

  function comeBack() {
    focused = true
    Object.assign(document, { visibilityState: 'visible' })
    fire('visibilitychange')
    fire('focus')
  }

  async function rejectedAutofill(states: Array<{ processing: boolean, error: string | null }> = []) {
    const login = passkeyLogin({ autofill: true }, state => states.push(state))
    await login.start()
    await tick()

    // Safari turns autofill down when the window isn't focused.
    browser.prompts[0].reject(new DOMException('The document is not focused.', 'NotAllowedError'))
    await tick()
    expect(browser.prompts).toHaveLength(1)

    return login
  }

  test('offers autofill again once when the window gets focus back', async () => {
    const states: Array<{ processing: boolean, error: string | null }> = []
    const login = await rejectedAutofill(states)

    // Returning to a window fires focus and visibilitychange together: one request.
    fire('focus')
    fire('visibilitychange')
    fire('focus')
    await tick()

    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true])
    expect(browser.prompts[1].signal?.aborted).toBe(false)
    expect(states.every(state => state.error === null)).toBe(true)
    login.stop()
  })

  test('waits for the next focus after a re-armed request is turned down again', async () => {
    const login = await rejectedAutofill()

    fire('focus')
    await tick()
    expect(browser.prompts).toHaveLength(2)

    // Turned down again with no new event: nothing, however often it happens.
    browser.prompts[1].reject(notFocused())
    await tick()
    await tick()
    expect(browser.prompts).toHaveLength(2)

    fire('focus')
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true, true])
    login.stop()
  })

  test('offers autofill once when it is turned down after focus already came back', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    // The user comes back before the extension gets round to rejecting.
    fire('focus')
    await tick()
    expect(browser.prompts).toHaveLength(1)

    browser.prompts[0].reject(notFocused())
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true])
    expect(browser.prompts[1].signal?.aborted).toBe(false)

    // That one fails straight away too: no event since, so no loop.
    browser.prompts[1].reject(notFocused())
    await tick()
    await tick()
    expect(browser.prompts).toHaveLength(2)

    fire('focus')
    await tick()
    expect(browser.prompts).toHaveLength(3)
    login.stop()
  })

  test('fetches options once per return when the user keeps leaving and the extension keeps rejecting', async () => {
    const login = await rejectedAutofill()

    for (let cycle = 1; cycle <= 3; cycle++) {
      // visibilitychange re-arms, and the focus right after lands on the new request.
      comeBack()
      await tick()
      expect(browser.prompts).toHaveLength(cycle + 1)

      // Gone again before the extension rejects: nothing until the next return.
      leave()
      browser.prompts[cycle].reject(new DOMException('The document is not focused.', 'NotAllowedError'))
      await tick()
      await tick()
      expect(browser.prompts).toHaveLength(cycle + 1)
    }

    expect(browser.requested).toHaveLength(4)
    login.stop()
  })

  test('offers autofill once straight away when the return\'s second event lands on the new request and it is turned down while still focused', async () => {
    const login = await rejectedAutofill()

    comeBack()
    await tick()
    expect(browser.prompts).toHaveLength(2)

    browser.prompts[1].reject(notFocused())
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true, true])
    login.stop()
  })

  test('forgets focus came back once the tab is hidden, and waits until it is visible again', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    fire('focus')
    Object.assign(document, { visibilityState: 'hidden' })
    fire('visibilitychange')

    // hasFocus() stays true here, so only the hidden event stops the re-offer.
    browser.prompts[0].reject(new DOMException('', 'NotAllowedError'))
    await tick()
    await tick()
    expect(browser.prompts).toHaveLength(1)

    fire('visibilitychange')
    await tick()
    expect(browser.prompts).toHaveLength(1)

    Object.assign(document, { visibilityState: 'visible' })
    fire('visibilitychange')
    await tick()
    expect(browser.prompts).toHaveLength(2)
    login.stop()
  })

  test('does not count a visibility change while hidden as focus coming back', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    Object.assign(document, { visibilityState: 'hidden' })
    fire('visibilitychange')
    browser.prompts[0].reject(notFocused())
    await tick()
    await tick()

    expect(browser.prompts).toHaveLength(1)
    login.stop()
  })

  test('forgets focus came back once the window loses it', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    fire('focus')
    // hasFocus() stays true here, so only the blur event stops the re-offer.
    fire('blur')
    browser.prompts[0].reject(notFocused())
    await tick()
    await tick()
    expect(browser.prompts).toHaveLength(1)

    fire('focus')
    await tick()
    expect(browser.prompts).toHaveLength(2)
    login.stop()
  })

  test('does not offer autofill straight away when the page no longer has focus', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    fire('focus')
    focused = false
    browser.prompts[0].reject(notFocused())
    await tick()
    await tick()
    expect(browser.prompts).toHaveLength(1)

    focused = true
    fire('focus')
    await tick()
    expect(browser.prompts).toHaveLength(2)
    login.stop()
  })

  test('treats a 403 with x-csrf-error as an expired session, and any other 403 as a failed sign in', async () => {
    const errors: Array<[string | null, boolean | undefined]> = []
    const callbacks = { onError: (message: string | null, retry?: boolean) => errors.push([message, retry]), onFinish: () => {} }

    signInWith('passkey', {}, false, callbacks)
    signInWith('passkey', {}, false, callbacks)
    signInWith('passkey', {}, false, callbacks)

    expect(browser.visits[0].options.onHttpException({ status: 403, headers: { 'x-csrf-error': 'token-mismatch' } })).toBe(false)
    expect(browser.visits[1].options.onHttpException({ status: 403, headers: { 'X-CSRF-Error': 'token-mismatch' } })).toBe(false)
    expect(browser.visits[2].options.onHttpException({ status: 403, headers: {} })).toBe(false)

    expect(errors).toEqual([
      ['Your session expired. Refresh the page and try again.', false],
      ['Your session expired. Refresh the page and try again.', false],
      ['Sign-in failed. Please try again.', undefined],
    ])
  })

  test('asks for options again on return only when fetching them failed while the page was hidden, and never after a 419 or 429', async () => {
    const network = () => Promise.reject(new TypeError('Failed to fetch'))
    const status = (code: number, headers?: Record<string, string>) => Promise.resolve({ ok: false, status: code, headers: new Headers(headers), json: async () => ({ message: 'No.' }) })
    const cases: Array<[string, () => Promise<unknown>, boolean, number]> = [
      ['419 while hidden', () => status(419), true, 1],
      ['403 csrf mismatch while hidden', () => status(403, { 'X-CSRF-Error': 'token-mismatch' }), true, 1],
      ['plain 403 while hidden', () => status(403), true, 2],
      ['429 while hidden', () => status(429), true, 1],
      ['500 while hidden', () => status(500), true, 2],
      ['network while hidden', network, true, 2],
      ['500 in view', () => status(500), false, 1],
      ['network in view', network, false, 1],
    ]

    for (const [name, fail, hidden, expected] of cases) {
      let answer!: () => void
      const requested: string[] = []
      globalThis.fetch = ((url: string, { signal }: { signal?: AbortSignal } = {}) => {
        requested.push(url)

        return new Promise((resolve, reject) => {
          answer = () => fail().then(resolve, reject)
          signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')))
        })
      }) as any

      const login = passkeyLogin({ autofill: true }, () => {})
      await login.start()
      await tick()

      // Focus comes back while the options are on their way (in view), or
      // the user leaves first (hidden); then they come back once more.
      if (hidden) {
        leave()
      } else {
        fire('focus')
      }
      answer()
      await tick()
      await tick()
      comeBack()
      await tick()
      comeBack()
      await tick()

      expect([name, requested.length]).toEqual([name, expected])
      expect(browser.prompts).toHaveLength(0)
      login.stop()
    }
  })

  test('does not offer autofill again on focus after it was turned down in view, such as a cancelled sheet', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    // 1Password locked hands autofill to the native sign-in sheet; the user cancels it.
    browser.prompts[0].reject(new DOMException('The request is not allowed by the user agent or the platform in the current context, possibly because the user denied permission.', 'NotAllowedError'))
    await tick()

    for (let cycle = 0; cycle < 3; cycle++) {
      leave()
      comeBack()
      await tick()
    }

    expect(browser.prompts).toHaveLength(1)
    expect(browser.requested).toHaveLength(1)
    login.stop()
  })

  test('does not offer autofill straight away after a rejection in view, even with focus back while it waited', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    fire('focus')
    browser.prompts[0].reject(new DOMException('', 'NotAllowedError'))
    await tick()
    await tick()
    fire('focus')
    await tick()

    expect(browser.prompts).toHaveLength(1)
    login.stop()
  })

  test('recognises Safari\'s and Chromium\'s not focused rejections whatever their case, only as a NotAllowedError', async () => {
    const cases: Array<[unknown, boolean]> = [
      [new DOMException('Not focused', 'InvalidStateError'), false],
      [new DOMException('THE DOCUMENT IS NOT FOCUSED.', 'NotAllowedError'), true],
      [new DOMException('The operation is not allowed at this time because the page does not have focus.', 'NotAllowedError'), true],
      // An extension rejecting with a plain object rather than a DOMException.
      [{ name: 'NotAllowedError', message: 'The document is not focused.' }, true],
      [{ name: 'NotAllowedError', message: 42 }, false],
    ]

    for (const [error, rearms] of cases) {
      const before = browser.prompts.length
      const login = passkeyLogin({ autofill: true }, () => {})
      await login.start()
      await tick()

      browser.prompts[before].reject(error)
      await tick()
      fire('focus')
      await tick()

      expect([error, browser.prompts.length - before]).toEqual([error, rearms ? 2 : 1])
      login.stop()
    }
  })

  test('does not bring autofill back on focus once the button was used', async () => {
    const login = await rejectedAutofill()

    login.signIn()
    await tick()
    browser.prompts[1].reject(cancelled())
    await tick()

    leave()
    comeBack()
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false])
    login.stop()
  })

  test('does not offer autofill again after another ceremony took it over while the tab was hidden', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    leave()
    const prompt = keyPrompt()
    const key = prompt(challenge)
    await tick()
    expect(browser.prompts[0].signal?.aborted).toBe(true)

    browser.prompts[1].resolve({ id: 'key' })
    await key
    await tick()
    comeBack()
    await tick()

    expect(browser.prompts).toHaveLength(2)
    login.stop()
  })

  test('takes the page as focused where it can\'t ask', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    delete (document as any).hasFocus
    fire('focus')
    browser.prompts[0].reject(notFocused())
    await tick()

    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true])
    login.stop()
  })

  test('offers autofill again on return after it failed while the tab was hidden', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    leave()
    browser.prompts[0].reject(new DOMException('', 'NotAllowedError'))
    await tick()
    expect(browser.prompts).toHaveLength(1)

    // Visible again but the window doesn't have focus yet: wait for it.
    Object.assign(document, { visibilityState: 'visible' })
    fire('visibilitychange')
    await tick()
    expect(browser.prompts).toHaveLength(1)

    focused = true
    fire('focus')
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true])
    login.stop()
  })

  test('ignores stray focus events while the page has no focus, and waits for a real one', async () => {
    const login = await rejectedAutofill()

    // Safari and 1Password fire focus at a window the user has left.
    focused = false
    fire('focus')
    fire('focus')
    await tick()
    expect(browser.prompts).toHaveLength(1)

    focused = true
    fire('focus')
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true])
    login.stop()
  })

  test('forgets a real focus once a stray focus event says the page lost it', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    fire('focus')
    focused = false
    fire('focus')
    // Focused again by the time Safari rejects, but no real focus event since the stray one.
    focused = true
    browser.prompts[0].reject(notFocused())
    await tick()
    await tick()
    expect(browser.prompts).toHaveLength(1)

    fire('focus')
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true])
    login.stop()
  })

  test('does not count a stray focus event as focus coming back', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    focused = false
    fire('focus')
    // The page has focus again by the time Safari rejects, but no event said so.
    focused = true
    browser.prompts[0].reject(notFocused())
    await tick()
    await tick()
    expect(browser.prompts).toHaveLength(1)

    fire('focus')
    await tick()
    expect(browser.prompts).toHaveLength(2)
    login.stop()
  })

  test('offers autofill when the ceremony holding the lock was aborted but hasn\'t let go yet', async () => {
    const login = await rejectedAutofill()
    browser.letsGoAfter = 40
    const prompt = keyPrompt()

    const key = prompt(challenge)
    await tick()
    expect(browser.prompts).toHaveLength(2)

    prompt.abort()
    fire('focus')
    await wait(80)

    expect(await key).toBeNull()
    expect(browser.refused).toBe(0)
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false, true])
    expect(browser.prompts[2].signal?.aborted).toBe(false)
    login.stop()
  })

  test('does not abort another ceremony on the page when focus comes back', async () => {
    const login = await rejectedAutofill()
    const prompt = keyPrompt()

    const key = prompt(challenge)
    await tick()
    expect(browser.prompts).toHaveLength(2)

    fire('focus')
    fire('visibilitychange')
    await tick()
    expect(browser.prompts).toHaveLength(2)
    expect(browser.prompts[1].signal?.aborted).toBe(false)

    browser.prompts[1].resolve({ id: 'key' })
    expect(await key).toEqual({ id: 'key' })
    await tick()

    // The next focus, with the page's ceremony done, offers autofill again.
    fire('focus')
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false, true])
    login.stop()
  })

  test('does not abort another instance\'s explicit prompt when focus comes back', async () => {
    const other = passkeyLogin({}, () => {})
    const login = await rejectedAutofill()

    other.signIn()
    await tick()
    fire('focus')
    await tick()

    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false])
    expect(browser.prompts[1].signal?.aborted).toBe(false)
    login.stop()
    other.stop()
  })

  test('does not offer autofill again after another ceremony took it over', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    // A key prompt elsewhere on the page aborts the waiting autofill.
    const prompt = keyPrompt()
    const key = prompt(challenge)
    await tick()
    expect(browser.prompts).toHaveLength(2)
    expect(browser.prompts[0].signal?.aborted).toBe(true)

    fire('focus')
    await tick()
    expect(browser.prompts).toHaveLength(2)
    expect(browser.prompts[1].signal?.aborted).toBe(false)

    browser.prompts[1].resolve({ id: 'key' })
    await key
    await tick()
    fire('focus')
    await tick()
    expect(browser.prompts).toHaveLength(2)
    login.stop()
  })

  test('forgets a turned down autofill when the page is hidden', async () => {
    const login = await rejectedAutofill()

    fire('pagehide')
    fire('focus')
    await tick()

    expect(browser.prompts).toHaveLength(1)
    login.stop()
  })

  test('forgets a turned down autofill when stopped, even if started again', async () => {
    const login = await rejectedAutofill()
    const requested = browser.requested.length

    // A remount: focus comes back while support is checked again.
    login.stop()
    const started = login.start()
    fire('focus')
    await started
    await tick()

    expect(browser.requested).toHaveLength(requested + 1)
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true])
    login.stop()
  })

  test('offers autofill again when the tab becomes visible, not while it is hidden', async () => {
    const login = await rejectedAutofill()

    Object.assign(document, { visibilityState: 'hidden' })
    fire('visibilitychange')
    await tick()
    expect(browser.prompts).toHaveLength(1)

    Object.assign(document, { visibilityState: 'visible' })
    fire('visibilitychange')
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true])
    login.stop()
  })

  test('leaves an autofill request that is still waiting alone', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    fire('focus')
    fire('visibilitychange')
    await tick()

    expect(browser.prompts).toHaveLength(1)
    expect(browser.prompts[0].signal?.aborted).toBe(false)
    login.stop()
  })

  test('does nothing after an autofill request was aborted', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    // Leaving the page aborts autofill; coming back without the bfcache isn't a re-arm.
    fire('pagehide')
    await tick()
    fire('focus')
    await tick()

    expect(browser.prompts).toHaveLength(1)
    login.stop()
  })

  test('does nothing once stopped', async () => {
    const login = await rejectedAutofill()
    const handlers = [...listeners.get('focus')!, ...listeners.get('visibilitychange')!]

    login.stop()
    handlers.forEach(fn => fn({}))
    await tick()

    expect(browser.prompts).toHaveLength(1)
  })

  test('does nothing while an explicit attempt is open or signing in', async () => {
    const states: Array<{ processing: boolean, error: string | null }> = []
    const login = await rejectedAutofill(states)

    login.signIn()
    await tick()
    fire('focus')
    await tick()
    expect(browser.prompts.map(prompt => prompt.autofill)).toEqual([true, false])
    expect(browser.prompts[1].signal?.aborted).toBe(false)

    browser.prompts[1].resolve({ id: 'explicit' })
    await tick()
    expect(states.at(-1)).toEqual({ processing: true, error: null })
    fire('focus')
    await tick()
    expect(browser.prompts).toHaveLength(2)
    login.stop()
  })

  test.each([
    ['419', { status: 419 }],
    ['403 with x-csrf-error', { status: 403, headers: { 'x-csrf-error': 'token-mismatch' } }],
    ['429', { status: 429 }],
  ])('does not offer autofill again after a sign in that said not to retry (%s)', async (_name, response) => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()
    await tick()

    browser.prompts[0].resolve({ id: 'autofill' })
    await tick()
    browser.visits[0].options.onHttpException(response)
    browser.visits[0].options.onFinish()
    await tick()

    fire('focus')
    fire('visibilitychange')
    await tick()

    expect(browser.prompts).toHaveLength(1)
    login.stop()
  })

  test('adds its listeners on start() and removes them on stop()', async () => {
    const login = passkeyLogin({ autofill: true }, () => {})
    await login.start()

    for (const type of ['pagehide', 'pageshow', 'focus', 'blur', 'visibilitychange']) {
      expect(listeners.get(type)?.size).toBe(1)
    }

    login.stop()

    for (const type of ['pagehide', 'pageshow', 'focus', 'blur', 'visibilitychange']) {
      expect(listeners.get(type)?.size).toBe(0)
    }
  })
})
