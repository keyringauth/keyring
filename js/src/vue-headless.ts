import { computed, onBeforeUnmount, onMounted, reactive, ref, shallowRef, toRaw, unref, type Component } from 'vue'
import type { PasskeyLoginOptions } from './challenge.js'
import { challengeFields, challengeFlow, passkeyLogin, submitForm, type Answer, type ChallengeOptions, type Navigate, type SubmitOptions } from './headless.js'
import type { Purpose } from './routes.js'
import type { AuthenticatorSummary, ChallengeProps } from './types.js'
import { supportsWebAuthn } from './webauthn.js'

export * from './index.js'
export * from './headless.js'

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
type Fields = Record<string, any>

export interface FormMethods<T extends Fields> {
  errors: Record<string, string>
  readonly hasErrors: boolean
  /** A failure that's neither a field's nor a page to go to, until the next submit. */
  error: string | null
  processing: boolean
  /** The fields, without the form's own state and methods. */
  data(): T
  setError(key: string | Record<string, string>, message?: string): void
  clearErrors(...fields: string[]): void
  reset(...fields: Array<keyof T & string>): void
  submit(method: Method, url: string, options?: SubmitOptions): Promise<Answer>
  get(url: string, options?: SubmitOptions): Promise<Answer>
  post(url: string, options?: SubmitOptions): Promise<Answer>
  put(url: string, options?: SubmitOptions): Promise<Answer>
  patch(url: string, options?: SubmitOptions): Promise<Answer>
  delete(url: string, options?: SubmitOptions): Promise<Answer>
}

export type Form<T extends Fields = Fields> = T & FormMethods<T>

/**
 * A deep copy of a form's fields, which may be reactive or refs: structuredClone()
 * refuses a proxy. Arrays and plain objects are copied, as is anything
 * structuredClone() can copy, such as a Date. The rest, such as a File, is
 * kept as it is.
 */
function copy<T>(value: T): T {
  const raw = toRaw(unref(value)) as T

  if (Array.isArray(raw)) {
    return raw.map(copy) as T
  }

  if (typeof raw !== 'object' || raw === null) {
    return raw
  }

  const prototype = Object.getPrototypeOf(raw)

  if (prototype === Object.prototype || prototype === null) {
    return Object.fromEntries(Object.entries(raw).map(([key, item]) => [key, copy(item)])) as T
  }

  try {
    return structuredClone(raw)
  } catch {
    return raw
  }
}

/**
 * A form that posts with json(), shaped like Inertia's useForm: the fields
 * sit on the form for v-model, beside `errors`, `processing`, and `post()`
 * and friends. With `navigate`, it goes where an answer says, as an Inertia
 * form follows a redirect: a 202 challenge, a 423 for step-up, or the page
 * after. `error` holds a failure that's neither a field's nor a page to go
 * to, such as a 419 or a network failure, until the next submit.
 */
export function useForm<T extends Fields>(initial: T, { navigate }: { navigate?: Navigate } = {}): Form<T> {
  const defaults = copy(initial)
  const keys = Object.keys(defaults) as Array<keyof T & string>

  const form: Form<T> = reactive({
    ...copy(defaults),
    errors: {},
    get hasErrors() {
      return Object.keys(form.errors).length > 0
    },
    error: null,
    processing: false,
    data: () => Object.fromEntries(keys.map(key => [key, form[key]])) as T,
    setError(key, message) {
      Object.assign(form.errors, typeof key === 'object' ? key : { [key]: message })
    },
    clearErrors(...fields) {
      form.errors = fields.length === 0 ? {} : Object.fromEntries(Object.entries(form.errors).filter(([field]) => !fields.includes(field)))
    },
    reset(...fields) {
      for (const key of fields.length === 0 ? keys : fields) {
        (form as Fields)[key] = copy(defaults[key])
      }
    },
    submit: (method, url, options = {}) => submitForm(method, url, form.data(), { navigate, ...options }, {
      setErrors: (errors) => {
        form.errors = errors
      },
      setProcessing: (processing) => {
        form.processing = processing
      },
      setFormError: (message) => {
        form.error = message
      },
    }),
    get: (url, options) => form.submit('GET', url, options),
    post: (url, options) => form.submit('POST', url, options),
    put: (url, options) => form.submit('PUT', url, options),
    patch: (url, options) => form.submit('PATCH', url, options),
    delete: (url, options) => form.submit('DELETE', url, options),
  } satisfies FormMethods<T>) as Form<T>

  return form
}

/**
 * The challenge once its props are there, as factor components get it.
 * Before then, useChallenge() gives `props` as null.
 */
export interface Challenge {
  form: Form
  props: ChallengeProps
  loading: boolean
  error: string | null
  component: Component | undefined
  submit: (data?: Record<string, unknown>) => Promise<void>
  verifyKey: () => Promise<void>
  switchTo: (option: AuthenticatorSummary) => Promise<void>
  send: () => Promise<void>
  reload: () => Promise<void>
}

export type PendingChallenge = Omit<Challenge, 'props' | 'component'> & { props: null, component: undefined }

/**
 * Everything a challenge or confirm page needs, as the Inertia hook gives
 * it, for a frontend Laravel doesn't serve. It's reactive, so pass it
 * straight to factor components. It loads the page's props once mounted
 * (in the browser only) unless given `props`, and `props` is null until
 * then. Answers that leave the page go to `navigate`.
 */
export function useChallenge(purpose: Purpose, factors: Record<string, Component>, options: ChallengeOptions = {}): Challenge | PendingChallenge {
  const form = useForm<Fields>(challengeFields(), { navigate: options.navigate })
  const props = shallowRef<ChallengeProps | null>(options.props ?? null)
  const loading = ref(options.props === undefined)
  const error = ref<string | null>(null)

  const flow = challengeFlow(purpose, options, () => form, (state) => {
    props.value = state.props
    loading.value = state.loading
    error.value = state.error
  })

  // start() never rejects: a failed load, or a navigate that threw, is `error`.
  onMounted(() => flow.start())
  onBeforeUnmount(() => flow.stop())

  return reactive({
    form,
    props,
    loading,
    error,
    component: computed(() => props.value ? factors[props.value.factor] : undefined),
    submit: flow.submit,
    verifyKey: flow.verifyKey,
    switchTo: (option: AuthenticatorSummary) => flow.switchTo(option),
    send: flow.send,
    reload: flow.reload,
  }) as Challenge | PendingChallenge
}

/**
 * Sign in with a passkey, without a username, going where the answer says
 * with `navigate`. With `autofill`, passkeys are offered in the email
 * field's autofill (give it autocomplete="username webauthn").
 */
export function usePasskeyLogin(options: PasskeyLoginOptions & { navigate?: Navigate } = {}) {
  const supported = ref(false)
  const processing = ref(false)
  const error = ref<string | null>(null)

  const login = passkeyLogin(options, (state) => {
    processing.value = state.processing
    error.value = state.error
  })

  onMounted(() => {
    supported.value = supportsWebAuthn()
    login.start()
  })

  onBeforeUnmount(() => login.stop())

  return { supported, processing, error, signIn: login.signIn }
}
