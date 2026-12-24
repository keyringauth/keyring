import { keyPrompt, errorMessage, passkeyLoginWith, type PasskeyLoginOptions, type PasskeyLoginState } from './challenge.js'
import { isCsrfMismatch, json, KeyringRequestError, type RefusalReason } from './http.js'
import { routes, type Purpose } from './routes.js'
import type { AuthenticatorSummary, ChallengeProps } from './types.js'

/**
 * The framework-free half of the headless bindings, for a frontend Laravel
 * doesn't serve: every request goes through json(), so configureRequests()
 * applies, and nothing here needs Inertia. The app's own router moves
 * between pages, through the `navigate` callback it passes in.
 */
export { challengeFields, errorMessage, keyCredential, keyPrompt, type PasskeyLoginOptions, type PasskeyLoginState } from './challenge.js'
export { passkeyCredential } from './login.js'
export { isLastLoginMethod, lastLoginMethod, type LastLoginMethodOptions } from './last-login-method.js'
export { isAbort } from './webauthn.js'
export type { RefusalReason } from './http.js'

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

/**
 * Where an answer sends the browser. `page` is the name of one of Keyring's
 * pages, such as "challenge", "confirm" or "login", and `redirect` a URL on
 * Laravel or from Keyring's config, such as `home`. Go by `page` when there
 * is one. `status` is the answer's slug, such as "authenticated", and
 * `answer` its whole body, with any `errors` for the page it sends you to.
 * `httpStatus` is the HTTP status of a request that failed, such as 423 or
 * 401, and null for one that worked.
 */
export interface Destination {
  page: string | null
  redirect: string | null
  status: string | null
  httpStatus: number | null
  answer: Record<string, any>
}

/** Moves to the frontend's page for a Destination, with the app's router. */
export type Navigate = (to: Destination) => unknown

/**
 * Where an answer, or a KeyringRequestError such as a step-up 423, sends
 * the browser. Laravel's own 401 for a guest, a body with only a `message`,
 * names no page, so it's given the login page. Null when it names neither a
 * page nor a redirect: stay put.
 */
export function destination(value: unknown): Destination | null {
  // A KeyringRequestError can hold an answer that worked, such as a 200
  // without the props loadChallenge() wanted.
  const httpStatus = value instanceof KeyringRequestError && value.status >= 400 ? value.status : null
  const answer = value instanceof KeyringRequestError ? value.data : value

  if (typeof answer !== 'object' || answer === null) {
    return null
  }

  const guest = httpStatus === 401 && Object.keys(answer).length === 1 && typeof answer.message === 'string'
  const redirect = typeof answer.redirect === 'string' ? answer.redirect : null
  const page = typeof answer.page === 'string' ? answer.page : guest ? 'login' : null

  if (page === null && redirect === null) {
    return null
  }

  return { page, redirect, status: typeof answer.status === 'string' ? answer.status : null, httpStatus, answer }
}

/**
 * What a request came back with, whether it worked or not. `errors` holds
 * the first message for each field of a validation error, as Inertia's
 * forms do, and `message` the answer's own. `reason` is why Keyring
 * refused, such as "throttled" or "account_locked", for telling refusals
 * apart without reading `message`, and null when the answer doesn't say.
 * `error` is the thrown KeyringRequestError, for a request that didn't
 * work. A form's request that got no answer at all, such as a network
 * failure, has `ok` false, `error` null and what went wrong in `message`.
 */
export interface Answer<T = Record<string, any>> {
  ok: boolean
  data: T
  errors: Record<string, string>
  message: string | null
  reason: RefusalReason | null
  error: KeyringRequestError | null
  to: Destination | null
}

/** Laravel's validation errors, the first message for each field. */
export function fieldErrors(errors: Record<string, string[] | string> | undefined): Record<string, string> {
  return Object.fromEntries(Object.entries(errors ?? {}).map(([field, messages]) => [field, Array.isArray(messages) ? messages[0] : messages]))
}

/**
 * A URL with a GET's fields in its query string, as Inertia sends them:
 * `tags[]=a`, `filter[name]=b`. Undefined fields are left out.
 */
function withQuery(url: string, fields: unknown): string {
  const params = new URLSearchParams()
  const add = (key: string, value: unknown): void => {
    if (value === undefined) {
      return
    }

    if (Array.isArray(value)) {
      value.forEach(item => add(`${key}[]`, item))
    } else if (typeof value === 'object' && value !== null) {
      Object.entries(value).forEach(([name, item]) => add(`${key}[${name}]`, item))
    } else {
      params.append(key, value === null ? '' : String(value))
    }
  }

  if (typeof fields === 'object' && fields !== null) {
    Object.entries(fields).forEach(([key, value]) => add(key, value))
  }

  const query = params.toString()

  if (query === '') {
    return url
  }

  const [path, hash] = url.includes('#') ? [url.slice(0, url.indexOf('#')), url.slice(url.indexOf('#'))] : [url, '']

  return `${path}${path.includes('?') ? '&' : '?'}${query}${hash}`
}

/**
 * json(), resolving to an Answer for an error status too. A GET sends its
 * body in the query string, since a GET can't have one. Only a request
 * that never got an answer, such as a network failure, still throws.
 */
export async function request<T = Record<string, any>>(method: Method, url: string, body?: unknown): Promise<Answer<T>> {
  try {
    const data = method === 'GET' ? await json<T>(method, withQuery(url, body)) : await json<T>(method, url, body)

    return { ok: true, data, errors: {}, message: null, reason: null, error: null, to: destination(data) }
  } catch (error) {
    if (!(error instanceof KeyringRequestError)) {
      throw error
    }

    return { ok: false, data: error.data, errors: fieldErrors(error.errors), message: error.message, reason: error.reason, error, to: destination(error) }
  }
}

export interface SubmitOptions {
  /** Goes to an answer's page or redirect. Without it, nothing navigates. */
  navigate?: Navigate
  /** The body to send in place of the form's fields. */
  transform?: (data: Record<string, any>) => unknown
  /**
   * Whether a failure goes in the form's `error`. True by default. The
   * challenge sets it false, as it shows the message as its own `error`.
   */
  formError?: boolean
  onSuccess?: (answer: Answer) => void
  onError?: (errors: Record<string, string>, answer: Answer) => void
  /** Called last, once any navigating is done. */
  onFinish?: () => void
}

/** Whether fetch() got no answer: a network failure, or a request aborted or timed out. */
function noAnswer(error: unknown): error is Error {
  return error instanceof TypeError || (error instanceof DOMException && (error.name === 'AbortError' || error.name === 'TimeoutError'))
}

/** The state a headless form keeps, which submitForm() sets. */
export interface FormState {
  setErrors: (errors: Record<string, string>) => void
  setProcessing: (processing: boolean) => void
  /** The form's own message: a failure that's neither a field's nor a page to go to. */
  setFormError?: (message: string | null) => void
}

/**
 * What the headless forms do on submit: send the fields, keep the errors,
 * and follow where the answer goes, a 423 for step-up and a 202 challenge
 * included. A failure with no field errors and nowhere to go, or no
 * `navigate` to take it there, becomes the form's error, as does a request
 * that got no answer: a network failure, or one aborted or timed out. Resolves once any navigating is done. Anything else that
 * throws, such as a body JSON can't hold, rejects.
 */
export async function submitForm(
  method: Method,
  url: string,
  data: Record<string, any>,
  { navigate, transform, formError = true, onSuccess, onError, onFinish }: SubmitOptions,
  form: FormState,
): Promise<Answer> {
  const setFormError = formError ? form.setFormError : undefined

  form.setProcessing(true)
  form.setErrors({})
  setFormError?.(null)

  try {
    const body = transform ? transform(data) : data

    // A body JSON can't hold, such as a cyclic one, throws here, not as a
    // network failure.
    if (method !== 'GET') {
      JSON.stringify(body)
    }

    let answer: Answer

    // Only a request that got no answer: fetch() rejects with a TypeError,
    // or an AbortError or TimeoutError when its signal, such as
    // AbortSignal.timeout(), gives up. A transform, callback or custom
    // fetch that throws anything else still rejects.
    try {
      answer = await request(method, url, body)
    } catch (error) {
      if (!noAnswer(error)) {
        throw error
      }

      answer = { ok: false, data: {}, errors: {}, message: error.message, reason: null, error: null, to: null }
    }

    if (answer.ok) {
      onSuccess?.(answer)
    } else {
      form.setErrors(answer.errors)

      if (Object.keys(answer.errors).length === 0 && (answer.to === null || !navigate)) {
        setFormError?.(answer.message)
      }

      onError?.(answer.errors, answer)
    }

    if (answer.to && navigate) {
      await navigate(answer.to)
    }

    return answer
  } finally {
    form.setProcessing(false)
    onFinish?.()
  }
}

/**
 * A page's props, as Keyring answers a JSON request for one: the challenge
 * and confirm pages, and the pages emailed links open. Resolves to the
 * whole answer, `{ page, props }`, or a status for a page that sends you
 * on, such as `email-verified`. Throws a KeyringRequestError otherwise.
 */
export function loadPage<P = Record<string, any>>(url: string, options: { signal?: AbortSignal } = {}): Promise<{ page?: string, props?: P } & Record<string, any>> {
  return json('GET', url, undefined, options)
}

/**
 * The challenge or confirm page's props, for one authenticator or the
 * default. An answer without them, such as a status that sends you on,
 * throws a KeyringRequestError holding it, for destination() to read.
 */
export async function loadChallenge(purpose: Purpose, option?: Pick<AuthenticatorSummary, 'factor' | 'id'>, options: { signal?: AbortSignal } = {}): Promise<ChallengeProps> {
  const answer = await loadPage<ChallengeProps>(withQuery(routes.challenge(purpose, option?.factor), { authenticator: option?.id || undefined }), options)

  if (typeof answer?.props !== 'object' || answer.props === null) {
    throw new KeyringRequestError(200, typeof answer?.message === 'string' ? answer.message : 'The answer had no page to show.', {}, answer ?? {})
  }

  return answer.props
}

/** Show another of the user's authenticators ("try another way"): resolves to its props. */
export function switchTo(props: ChallengeProps, option: AuthenticatorSummary): Promise<ChallengeProps> {
  return loadChallenge(props.purpose, option)
}

/** Send a code, for factors that send one. */
export function sendCode(props: ChallengeProps): Promise<Answer> {
  return request('POST', routes.send(props.purpose, props.factor), { authenticator: props.authenticator.id })
}

/**
 * Sign in with a credential from passkeyCredential(), going where the
 * answer says. `onError` gets the first error message.
 */
export async function signInWith(
  factor: string,
  credential: Record<string, any>,
  remember: boolean,
  { onError, onFinish, navigate }: { onError: (message: string | null, retry?: boolean) => void, onFinish: () => void, navigate?: Navigate },
): Promise<void> {
  try {
    const answer = await request('POST', routes.loginWith(factor), { credential, remember })

    if (!answer.ok) {
      onError(Object.values(answer.errors)[0] ?? answer.message, !isCsrfMismatch(answer.error) && answer.error?.status !== 429)
    }

    if (answer.to && navigate) {
      await navigate(answer.to)
    }
  } catch (error) {
    onError(errorMessage(error))
  } finally {
    onFinish()
  }
}

export interface HeadlessPasskeyLoginOptions extends PasskeyLoginOptions {
  navigate?: Navigate
}

/**
 * A usernameless passkey sign in, without the framework: the Vue and React
 * hooks only keep its state. As the Inertia one, posting with json() and
 * going where the answer says with `navigate`.
 */
export function passkeyLogin({ navigate, ...options }: HeadlessPasskeyLoginOptions, onChange: (state: PasskeyLoginState) => void) {
  return passkeyLoginWith((factor, credential, remember, callbacks) => signInWith(factor, credential, remember, { ...callbacks, navigate }), options, onChange)
}

/** The few parts of a headless form a challenge drives. */
export interface ChallengeForm {
  submit: (method: Method, url: string, options?: SubmitOptions) => Promise<Answer>
  setError: (field: string, message: string) => void
  clearErrors: () => void
  reset: (...fields: string[]) => void
}

export interface ChallengeState {
  props: ChallengeProps | null
  loading: boolean
  error: string | null
}

export interface ChallengeOptions {
  /**
   * Goes to the frontend's page for an answer that leaves this one. Read
   * each time an answer comes, so it may be swapped for a newer one.
   */
  navigate?: Navigate
  /** Props the app loaded itself. Without them, start() loads them. */
  props?: ChallengeProps
}

/**
 * The challenge or confirm page without the framework: the Vue and React
 * hooks keep its state and the form. It loads the page's props, and loads
 * them again where Inertia would visit the page again: after "try another
 * way", after sending a code, and when an answer names this same page, such
 * as a challenge for one more factor. Answers that leave the page go to
 * `navigate`, and without one, their message is `error`. Call start() once
 * mounted and stop() when unmounting.
 */
export function challengeFlow(
  purpose: Purpose,
  options: ChallengeOptions,
  form: () => ChallengeForm,
  onChange: (state: ChallengeState) => void,
) {
  // Loading until start() says otherwise, when there are no props yet, so
  // the first paint (and the server's) isn't taken for "nothing loaded".
  const state: ChallengeState = { props: options.props ?? null, loading: options.props === undefined, error: null }
  const promptForKey = keyPrompt()
  const page = purpose === 'login' ? 'challenge' : 'confirm'
  let loads = 0
  let loadingController: AbortController | null = null
  let stopped = false

  function set(changes: Partial<ChallengeState>): void {
    if (!stopped) {
      onChange({ ...Object.assign(state, changes) })
    }
  }

  /**
   * Go where an answer says: here means loading this page again, unless
   * that's already been done once. Resolves to whether anything took the
   * answer: false without a `navigate`, or for this page once more.
   */
  async function go(to: Destination, again = true): Promise<boolean> {
    if (to.page === page) {
      if (again) {
        await load(undefined, false)
      }

      return again
    }

    const navigate = options.navigate

    if (!navigate) {
      return false
    }

    await navigate(to)

    return true
  }

  /**
   * Whether a failed answer's message is `error`: when nothing took it, and
   * it has no field errors to show here. Errors for another page, such as
   * a sign in that ran out naming the login page's username field, don't
   * show here, so the message does.
   */
  function shows(answer: Pick<Answer, 'errors' | 'to'>, taken: boolean): boolean {
    return !taken && (Object.keys(answer.errors).length === 0 || (answer.to !== null && answer.to.page !== page))
  }

  /**
   * A failed answer: field errors on the form, then where it goes, and its
   * message as `error` when shows() says so. With `stale`, the page has
   * moved on, so only an answer that leaves it is followed.
   */
  async function failed(answer: Pick<Answer, 'errors' | 'message' | 'to'>, { again = true, stale = false } = {}): Promise<void> {
    if (stale) {
      if (answer.to && answer.to.page !== page) {
        await go(answer.to)
      }

      return
    }

    for (const [field, message] of Object.entries(answer.errors)) {
      form().setError(field, message)
    }

    const taken = answer.to ? await go(answer.to, again) : false

    if (shows(answer, taken)) {
      set({ error: answer.message })
    }
  }

  async function load(option?: Pick<AuthenticatorSummary, 'factor' | 'id'>, again = true): Promise<void> {
    promptForKey.abort()
    loadingController?.abort()
    const controller = (loadingController = new AbortController())
    const load = ++loads
    set({ loading: true, error: null })

    try {
      const props = await loadChallenge(purpose, option, { signal: controller.signal })

      if (load === loads) {
        set({ props, loading: false })
      }
    } catch (error) {
      if (load !== loads) {
        return
      }

      set({ loading: false })

      if (!(error instanceof KeyringRequestError)) {
        return set({ error: errorMessage(error) })
      }

      try {
        // A confirm that ran out starts again on this page, once.
        await failed({ errors: fieldErrors(error.errors), message: error.message, to: destination(error) }, { again })
      } catch (error) {
        set({ error: errorMessage(error) })
      }
    }
  }

  async function submit(data: Record<string, unknown> = {}): Promise<void> {
    const props = state.props

    if (props === null) {
      return
    }

    set({ error: null })

    try {
      let taken = false
      const answer = await form().submit('POST', routes.verify(purpose, props.factor), {
        transform: fields => ({ ...fields, ...data, authenticator: props.authenticator.id }),
        // The message goes in the challenge's `error`, not the form's too.
        formError: false,
        navigate: async to => {
          taken = await go(to)
        },
        onFinish: () => form().reset('code', 'password'),
      })

      if (!answer.ok && shows(answer, taken)) {
        set({ error: answer.message })
      }
    } catch (error) {
      set({ error: errorMessage(error) })
    }
  }

  return {
    /** Loads the props, unless given. Never rejects: what failed is `error`. */
    start(): Promise<void> {
      stopped = false

      return state.props === null ? load() : Promise.resolve()
    },
    /** Drop whatever is still loading. */
    stop(): void {
      stopped = true
      loads++
      loadingController?.abort()
      loadingController = null
      promptForKey.abort()
    },
    reload: () => load(state.props?.authenticator),
    submit,
    /** Run the passkey or security key prompt, then submit. */
    async verifyKey(): Promise<void> {
      const props = state.props

      if (props === null) {
        return
      }

      const at = loads
      form().clearErrors()

      try {
        const credential = await promptForKey(props)

        if (credential && loads === at && state.props === props) {
          await submit({ credential })
        }
      } catch (error) {
        if (loads === at && state.props === props) {
          form().setError('credential', errorMessage(error))
        }
      }
    },
    switchTo(option: AuthenticatorSummary): Promise<void> {
      form().clearErrors()
      form().reset('code', 'password')

      return load(option)
    },
    async send(): Promise<void> {
      const props = state.props

      if (props === null) {
        return
      }

      const at = loads
      form().clearErrors()
      set({ error: null })

      try {
        const answer = await sendCode(props)

        if (answer.ok) {
          // Inertia would be sent back to the page, which now says it's
          // sent. Unless the user moved on meanwhile, such as to another way.
          if (loads === at && state.props === props) {
            await load(props.authenticator)
          }

          return
        }

        // Once moved on, the errors are another factor's, but a sign in
        // that ran out has run out whichever factor is showing.
        await failed(answer, { stale: loads !== at })
      } catch (error) {
        if (loads === at) {
          set({ error: errorMessage(error) })
        }
      }
    },
  }
}
