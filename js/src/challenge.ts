import { isCsrfMismatch, KeyringRequestError } from './http.js'
import { passkeyCredential } from './login.js'
import type { ChallengeProps } from './types.js'
import { getCredential, isAbort, supportsAutofill } from './webauthn.js'

/**
 * What the challenge page and passkey sign in share, whatever posts the
 * form: the Inertia bindings post with Inertia's router, the headless ones
 * with json(). Neither framework nor router is imported here.
 */

/** The fields every challenge form starts with. */
export const challengeFields = () => ({ code: '', password: '', trust: false })

/** Run the browser prompt for the challenge's passkey or security key. */
export function keyCredential(props: ChallengeProps, signal?: AbortSignal): Promise<Record<string, any>> {
  return getCredential(props.challenge.options, { signal })
}

/**
 * Maximum milliseconds a newer WebAuthn ceremony waits for an aborted one to
 * settle. Native browsers reject an aborted ceremony in a few milliseconds;
 * some extensions (such as 1Password) ignore AbortSignal on conditional
 * requests, so capping the wait avoids stalling a click and firing a ghost
 * modal prompt 30s later once the extension times out.
 */
const ABORT_SETTLE_MS = 150

let activeAbort: AbortController | null = null
let activeOpen: Promise<void> | null = null

function waitBriefly(promise: Promise<void>): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ABORT_SETTLE_MS)

    promise.finally(() => {
      clearTimeout(timer)
      resolve()
    })
  })
}

/**
 * Browsers allow one WebAuthn request at a time, and take a moment to let go
 * of one that was aborted: until then a new one is refused ("A request is
 * already pending"). Shared across the page so remounts (React StrictMode)
 * and transitions from login autofill to a 2FA challenge abort the prior
 * ceremony instead of colliding. Wait is bounded so an extension that ignores
 * AbortSignal cannot hang a new click indefinitely.
 */
function runExclusive<T>(controller: AbortController, request: () => Promise<T>): Promise<T> {
  if (activeAbort && activeAbort !== controller) {
    activeAbort.abort()
  }

  const previous = activeOpen
  activeAbort = controller

  const start = async () => {
    controller.signal.throwIfAborted()

    return request()
  }

  const next = previous === null ? start() : waitBriefly(previous).then(start)
  const settled: Promise<void> = next.then(() => {}, () => {}).then(() => {
    if (activeOpen === settled) {
      activeOpen = null
    }
    if (activeAbort === controller) {
      activeAbort = null
    }
  })

  activeOpen = settled

  return next
}

/** Whether the page has focus, taken as yes where it can't be asked. */
function hasFocus(): boolean {
  return typeof document === 'undefined' || typeof document.hasFocus !== 'function' || document.hasFocus()
}

/**
 * Whether autofill failed because nobody was looking at the page, so asking
 * again once they're back can work. WebKit (Safari) turns down autofill in a
 * document without focus with a NotAllowedError whose message, "The document
 * is not focused.", isn't translated, so the message tells it apart from a
 * user cancelling a prompt (Chromium's says it's not allowed "because the
 * page does not have focus"). Anything that fails while the page is hidden,
 * such as fetching the options while offline, counts too. Any other failure
 * (a cancelled sheet, an extension refusing while the page is in view and
 * focused) isn't asked again on focus: a password manager that turns
 * autofill into a modal sheet would otherwise show that sheet every time the
 * user came back.
 */
function unattended(error: unknown): boolean {
  if (typeof error === 'object' && error !== null && (error as { name?: unknown }).name === 'NotAllowedError' && /not focused|not have focus/i.test(errorMessage(error))) {
    return true
  }

  return typeof document !== 'undefined' && document.visibilityState === 'hidden'
}

/**
 * Whether the login options were refused in a way asking again wouldn't fix:
 * an expired session (see isCsrfMismatch()) or a rate limit (429).
 */
function refusedOptions(error: unknown): boolean {
  return error instanceof KeyringRequestError && (isCsrfMismatch(error) || error.status === 429)
}

export type KeyPrompt = ((props: ChallengeProps) => Promise<Record<string, any> | null>) & { abort: () => void }

/**
 * Make a key prompt for a challenge page. Browsers allow one prompt at a
 * time, so a newer call aborts the one still open and takes over. Resolves to
 * the credential, or null when the prompt was cancelled or replaced.
 */
export function keyPrompt(): KeyPrompt {
  let current: AbortController | null = null

  const prompt = (async (props: ChallengeProps) => {
    current?.abort()
    const controller = (current = new AbortController())

    try {
      const credential = await runExclusive(controller, () => keyCredential(props, controller.signal))

      return current === controller ? credential : null
    } catch (error) {
      if (current !== controller || isAbort(error)) {
        return null
      }

      throw error
    }
  }) as KeyPrompt

  prompt.abort = () => {
    current?.abort()
    current = null
  }

  return prompt
}

/**
 * An error's message: an Error's, or the string `message` of a plain object
 * (as some extensions reject with), or else the value as a string.
 */
export function errorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message
  }

  const message = typeof error === 'object' && error !== null ? (error as { message?: unknown }).message : undefined

  return typeof message === 'string' ? message : String(error)
}

export interface PasskeyLoginState {
  processing: boolean
  error: string | null
}

export interface PasskeyLoginOptions {
  factor?: string
  autofill?: boolean
  remember?: () => boolean
}

/**
 * Posts a passkey to sign in. `onError` gets the first error message (and
 * `retry = false` when re-arming autofill wouldn't help, such as an expired
 * session or a 429), and `onFinish` is called last, after `onError` too.
 */
export type SignInWith = (factor: string, credential: Record<string, any>, remember: boolean, callbacks: { onError: (message: string | null, retry?: boolean) => void, onFinish: () => void }) => void

/**
 * A usernameless passkey sign in, without the framework, posting with
 * `signInWith`: the hooks only keep its state. The newest request owns the
 * state. Autofill gives up quietly. It's offered again after a passkey picked
 * from it is refused, and when the page gets focus back after it failed
 * because the page wasn't being looked at (Safari turns it down when the
 * window isn't focused). Once the explicit button is used, as with Laravel's
 * passkeys package, it isn't offered again until start() (a remount) or a
 * bfcache restore: password managers such as 1Password can turn a re-offered
 * autofill into an unasked-for sign-in sheet. Call start() once mounted and
 * stop() when unmounting.
 */
export function passkeyLoginWith(
  signInWith: SignInWith,
  { factor = 'passkey', autofill = false, remember = () => false }: PasskeyLoginOptions,
  onChange: (state: PasskeyLoginState) => void,
) {
  const state: PasskeyLoginState = { processing: false, error: null }
  let current: AbortController | null = null
  let canAutofill = false
  let stopped = false
  // The explicit button was used since the page was (re)started, so autofill
  // isn't offered again until it's started afresh.
  let explicitUsed = false
  // The newest request was autofill, and it failed on its own because the
  // page wasn't being looked at (see unattended()), other than options
  // refused for an expired session or with a 429, which asking again
  // wouldn't help. Focus coming back offers it again, and so fetches new
  // options.
  let rearm = false
  // Focus came back while the newest request was still waiting, and hasn't
  // been lost since, so if it now fails on its own while the page still has
  // focus, there's no focus event left to offer it again.
  let regained = false

  function set(changes: Partial<PasskeyLoginState>): void {
    if (!stopped) {
      onChange({ ...Object.assign(state, changes) })
    }
  }

  function offerAutofill(): void {
    if (canAutofill && !stopped && !explicitUsed) {
      run(true)
    }
  }

  function onPageHide(): void {
    rearm = false
    current?.abort()
    current = null
  }

  // Autofill is offered again at most once per focus or visibility event, so a
  // browser that keeps turning it down can't make it loop. Only while the page
  // is in view and has focus: Safari and 1Password fire stray focus events at
  // a window that hasn't got it (and a visible tab without focus would only be
  // told "not focused" again), so those wait for a real return, as do hidden
  // ones. Not while another ceremony holds the shared lock (another passkey
  // sign in or a key prompt), as asking would abort it, unless that one was
  // already aborted: the next focus tries again.
  function onFocus(): void {
    if ((typeof document !== 'undefined' && document.visibilityState === 'hidden') || !hasFocus()) {
      regained = false

      return
    }

    if (!rearm) {
      regained = true
    } else if (activeAbort === null || activeAbort.signal.aborted) {
      offerAutofill()
    }
  }

  function onBlur(): void {
    regained = false
  }

  function onPageShow(event: PageTransitionEvent): void {
    if (event.persisted && !stopped) {
      // Coming back from the bfcache is a fresh visit to the page.
      explicitUsed = false
      set({ processing: false })
      offerAutofill()
    }
  }

  async function run(conditional: boolean): Promise<void> {
    rearm = false
    regained = false
    current?.abort()
    const controller = (current = new AbortController())
    const isCurrent = () => !stopped && current === controller

    if (!conditional) {
      explicitUsed = true
      set({ processing: true, error: null })
    }

    try {
      const credential = await runExclusive(controller, () => passkeyCredential(factor, { autofill: conditional, signal: controller.signal }))

      // The browser (or an extension ignoring AbortSignal) can still hand over
      // a passkey after a newer request took over or after stop().
      if (!isCurrent()) {
        return
      }

      // A passkey was picked (from autofill too), so it's being checked now.
      set({ processing: true, error: null })

      let retryAutofill = false

      signInWith(factor, credential, remember(), {
        onError: (message, retry = true) => {
          retryAutofill = retry

          if (isCurrent()) {
            set({ error: message })
          }
        },
        onFinish: () => {
          if (isCurrent()) {
            set({ processing: false })

            if (retryAutofill) {
              offerAutofill()
            }
          }
        },
      })
    } catch (caught) {
      if (!isCurrent()) {
        return
      }

      set({ processing: false })

      // Only an explicit "Sign in with a passkey" shows an error. Autofill
      // isn't offered again after it (see explicitUsed).
      if (!conditional) {
        set({ error: isAbort(caught) ? null : errorMessage(caught) })
      } else if (!controller.signal.aborted && !refusedOptions(caught) && unattended(caught)) {
        // Focus already came back while this request waited and the page
        // still has it: offer it once now (run() clears regained, so failing
        // again waits for an event). The lock is free: a ceremony taking it
        // would have aborted this one.
        if (regained && hasFocus()) {
          offerAutofill()
        } else {
          rearm = true
        }
      }
    }
  }

  return {
    async start(): Promise<void> {
      stopped = false
      explicitUsed = false
      set({ processing: false, error: null })

      if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
        window.addEventListener('pagehide', onPageHide)
        window.addEventListener('pageshow', onPageShow)
        window.addEventListener('focus', onFocus)
        window.addEventListener('blur', onBlur)
      }

      if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
        document.addEventListener('visibilitychange', onFocus)
      }

      canAutofill = autofill && await supportsAutofill()
      offerAutofill()
    },
    signIn: () => run(false),
    stop(): void {
      stopped = true
      rearm = false
      current?.abort()
      current = null

      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('pagehide', onPageHide)
        window.removeEventListener('pageshow', onPageShow)
        window.removeEventListener('focus', onFocus)
        window.removeEventListener('blur', onBlur)
      }

      if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
        document.removeEventListener('visibilitychange', onFocus)
      }
    },
  }
}
