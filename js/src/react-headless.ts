import { useEffect, useInsertionEffect, useRef, useState, type ComponentType } from 'react'
import type { PasskeyLoginOptions, PasskeyLoginState } from './challenge.js'
import { challengeFields, challengeFlow, passkeyLogin, submitForm, type Answer, type ChallengeOptions, type ChallengeState, type Navigate, type SubmitOptions } from './headless.js'
import type { Purpose } from './routes.js'
import type { AuthenticatorSummary, ChallengeProps } from './types.js'
import { supportsWebAuthn } from './webauthn.js'

export * from './index.js'
export * from './headless.js'

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
type Fields = Record<string, any>

/**
 * A form that posts with json(), shaped like Inertia's useForm: `data`,
 * `setData`, `errors`, `processing`, and `post()` and friends. With
 * `navigate`, it goes where an answer says, as an Inertia form follows a
 * redirect: a 202 challenge, a 423 for step-up, or the page after. `error`
 * holds a failure that's neither a field's nor a page to go to, such as a
 * refused CSRF token (an expired session) or a network failure, until the
 * next submit or clearErrors().
 */
export function useForm<T extends Fields>(initial: T, { navigate }: { navigate?: Navigate } = {}) {
  const [defaults] = useState(initial)
  const [data, setDataState] = useState<T>(initial)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [processing, setProcessing] = useState(false)
  const [error, setFormError] = useState<string | null>(null)
  // Read when submitting, so a submit right after setData() sends it.
  const latest = useRef({ data, navigate })

  // Once committed, not while rendering: a render that never commits, such
  // as a suspended one, mustn't swap it. Insertion effects don't run, or
  // warn, on the server.
  useInsertionEffect(() => {
    latest.current.navigate = navigate
  })

  function setData(key: keyof T | Partial<T>, value?: unknown): void {
    const next = typeof key === 'object' ? { ...latest.current.data, ...key } : { ...latest.current.data, [key]: value }

    latest.current.data = next
    setDataState(next)
  }

  function setError(key: string | Record<string, string>, message?: string): void {
    setErrors(errors => ({ ...errors, ...(typeof key === 'object' ? key : { [key]: message! }) }))
  }

  /** Without fields, clears `error` too. */
  function clearErrors(...fields: string[]): void {
    setErrors(errors => fields.length === 0 ? {} : Object.fromEntries(Object.entries(errors).filter(([field]) => !fields.includes(field))))

    if (fields.length === 0) {
      setFormError(null)
    }
  }

  function reset(...fields: Array<keyof T & string>): void {
    setData(fields.length === 0 ? defaults : Object.fromEntries(fields.map(field => [field, defaults[field]])) as Partial<T>)
  }

  function submit(method: Method, url: string, options: SubmitOptions = {}): Promise<Answer> {
    return submitForm(method, url, latest.current.data, { navigate: latest.current.navigate, ...options }, { setErrors, setProcessing, setFormError })
  }

  return {
    data,
    setData,
    errors,
    hasErrors: Object.keys(errors).length > 0,
    error,
    setFormError,
    processing,
    setError,
    clearErrors,
    reset,
    submit,
    get: (url: string, options?: SubmitOptions) => submit('GET', url, options),
    post: (url: string, options?: SubmitOptions) => submit('POST', url, options),
    put: (url: string, options?: SubmitOptions) => submit('PUT', url, options),
    patch: (url: string, options?: SubmitOptions) => submit('PATCH', url, options),
    delete: (url: string, options?: SubmitOptions) => submit('DELETE', url, options),
  }
}

export type Form<T extends Fields = Fields> = ReturnType<typeof useForm<T>>

/**
 * The challenge once its props are there, as factor components get it.
 * Before then, useChallenge() gives `props` as null.
 */
export interface Challenge {
  form: Form
  props: ChallengeProps
  loading: boolean
  error: string | null
  Component: FactorComponent | undefined
  submit: (data?: Record<string, unknown>) => Promise<void>
  verifyKey: () => Promise<void>
  switchTo: (option: AuthenticatorSummary) => Promise<void>
  send: () => Promise<void>
  reload: () => Promise<void>
}

export type PendingChallenge = Omit<Challenge, 'props' | 'Component'> & { props: null, Component: undefined }

export type FactorComponent = ComponentType<{ challenge: Challenge }>

/**
 * Everything a challenge or confirm page needs, as the Inertia hook gives
 * it, for a frontend Laravel doesn't serve. It loads the page's props once
 * mounted (in the browser only) unless given `props`, and `props` is null
 * until then. Answers that leave the page go to `navigate`.
 */
export function useChallenge(purpose: Purpose, factors: Record<string, FactorComponent>, options: ChallengeOptions = {}): Challenge | PendingChallenge {
  const form = useForm<Fields>(challengeFields(), { navigate: options.navigate })
  const formRef = useRef(form)
  // The flow reads `navigate` from here when an answer comes, so it's the
  // latest one, and missing when the app gives none.
  const latest = useRef<ChallengeOptions>({ props: options.props })
  const [state, setState] = useState<ChallengeState>({ props: options.props ?? null, loading: options.props === undefined, error: null })

  // Once committed, as in useForm().
  useInsertionEffect(() => {
    formRef.current = form
    latest.current.navigate = options.navigate
  })

  const [flow] = useState(() => challengeFlow(purpose, latest.current, () => formRef.current, setState))

  useEffect(() => {
    // start() never rejects: a failed load, or a navigate that threw, is `error`.
    flow.start()

    return () => flow.stop()
  }, [flow])

  const props = state.props

  return {
    form,
    props,
    loading: state.loading,
    error: state.error,
    Component: props ? factors[props.factor] : undefined,
    submit: flow.submit,
    verifyKey: flow.verifyKey,
    switchTo: (option: AuthenticatorSummary) => flow.switchTo(option),
    send: flow.send,
    reload: flow.reload,
  } as Challenge | PendingChallenge
}

/**
 * Sign in with a passkey, without a username, going where the answer says
 * with `navigate`. With `autofill`, passkeys are offered in the email
 * field's autofill (give it autoComplete="username webauthn").
 */
export function usePasskeyLogin({ autofill = false, factor = 'passkey', remember = () => false, navigate }: PasskeyLoginOptions & { navigate?: Navigate } = {}) {
  const [supported, setSupported] = useState(false)
  const [state, setState] = useState<PasskeyLoginState>({ processing: false, error: null })
  const login = useRef<ReturnType<typeof passkeyLogin> | null>(null)
  const latest = useRef({ remember, navigate })

  useEffect(() => {
    latest.current = { remember, navigate }
  })

  useEffect(() => {
    setSupported(supportsWebAuthn())

    const current = (login.current = passkeyLogin({
      factor,
      autofill,
      remember: () => latest.current.remember(),
      navigate: to => latest.current.navigate?.(to),
    }, setState))
    current.start()

    return () => current.stop()
  }, [autofill, factor])

  return { supported, ...state, signIn: () => login.current?.signIn() }
}
