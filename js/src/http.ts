/**
 * A fetch-compatible function: takes a URL and init, resolves to a Response.
 * The headers are always a plain object, so a wrapper can spread them.
 */
export type Fetcher = (url: string, init: RequestInit & { headers: Record<string, string> }) => Promise<Response>

export interface RequestOptions {
  /**
   * Where Laravel is, when the frontend is served from somewhere else, such
   * as "https://api.example.com". Every path json() is given, Keyring's
   * routes included, is sent there. null puts it back to the page's origin.
   */
  baseUrl?: string | null
  /**
   * fetch()'s credentials. By default "include" for a request to the
   * baseUrl when it's on another origin than the page, or when there's no
   * page (rendering on the server), so the session cookie goes with it.
   * "same-origin" otherwise, and always with a bearerToken store, which
   * needs no cookies.
   */
  credentials?: RequestCredentials
  /**
   * A URL that sets the XSRF-TOKEN cookie, such as Sanctum's
   * "/sanctum/csrf-cookie". When it's set and the cookie isn't there,
   * json() fetches it before sending anything but a GET.
   */
  csrfCookie?: string | null
  /** Used in place of the global fetch(), for SSR or extra headers. */
  fetch?: Fetcher
  /**
   * Origins besides the page's and the baseUrl's whose answers may hand
   * over a bearer token, such as "http://laravel.internal:8000" when your
   * fetch sends the baseUrl's requests there. Only a token from an answer
   * that came from the page's origin, the baseUrl's or one of these is
   * kept, judged by the Response's url, so a redirect elsewhere can't plant
   * one. Anything one of these answers sets the session, a redirect there
   * from the baseUrl included: list only origins you control, and set it
   * only where your fetch runs, on the server. A fetch of your own must
   * return the Response it got; one with no url counts as the baseUrl's.
   * Each must be an http or https origin. The token is still only added to
   * requests for the page's origin and the baseUrl.
   */
  tokenOrigins?: string[] | null
  /**
   * Hold the session in a bearer token rather than Laravel's cookies, for a
   * frontend on another site or a mobile app (the server's bearer tokens
   * feature). Your app keeps the token: get() reads it and set() stores
   * each new one Keyring sends. When a response carries a new token, get()
   * is read again before set() so a slower overlapping response cannot
   * overwrite a token stored by a request that started later (or an external
   * write of a new token); both get() and set() are serialized per store so
   * async stores cannot race. Requests ask for a token, send it as
   * "Authorization: Bearer", and send no XSRF token. The token only goes to
   * the page's own origin and the baseUrl. null goes back to cookies. When
   * set() throws or rejects, json() rejects with its error, though the
   * server has answered: the token is lost, and the session may be too.
   */
  bearerToken?: BearerTokenStore | null
}

/**
 * Where your app keeps a bearer token: memory, a mobile app's secure
 * storage, or wherever the docs' security page allows. Either may be async.
 */
export interface BearerTokenStore {
  get(): string | null | Promise<string | null>
  set(token: string): void | Promise<void>
}

/** The response header a new bearer token comes back in. */
export const BEARER_TOKEN_HEADER = 'Keyring-Session-Token'

const settings: { baseUrl: string, credentials?: RequestCredentials, csrfCookie: string | null, fetch?: Fetcher, tokenOrigins: string[], bearerToken: BearerTokenStore | null } = {
  baseUrl: '',
  csrfCookie: null,
  tokenOrigins: [],
  bearerToken: null,
}

const options = ['baseUrl', 'credentials', 'csrfCookie', 'fetch', 'tokenOrigins', 'bearerToken']

type TokenRecord = {
  seq: number
  mutating: boolean
  tokenlessGet: boolean
}

type StoreState = {
  tail: Promise<void>
  order: Map<string, TokenRecord>
}

let fetchingCsrfCookie: Promise<void> | null = null
let requestSequence = 0
const MAX_TRACKED_TOKENS = 1024
const storeStates = new WeakMap<BearerTokenStore, StoreState>()

function storeState(store: BearerTokenStore): StoreState {
  let state = storeStates.get(store)

  if (!state) {
    state = { tail: Promise.resolve(), order: new Map() }
    storeStates.set(store, state)
  }

  return state
}

/**
 * A 128-bit fingerprint for ordering tracked tokens without keeping raw
 * bearer tokens in module memory after sign-out.
 */
function tokenKey(token: string): string {
  let h1 = 0x811c9dc5
  let h2 = 0x9e3779b1
  let h3 = 0x85ebca77
  let h4 = 0xc2b2ae3d

  for (let i = 0; i < token.length; i++) {
    const c = token.charCodeAt(i)
    h1 = Math.imul(h1 ^ c, 0x01000193)
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b)
    h3 = Math.imul(h3 ^ (c * 31 + i), 0xc2b2ae35)
    h4 = Math.imul(h4 ^ ((c << 7) | (c >>> 9)), 0x27d4eb2f)
  }

  return `${(h1 >>> 0).toString(16)}:${(h2 >>> 0).toString(16)}:${(h3 >>> 0).toString(16)}:${(h4 >>> 0).toString(16)}`
}

function recordTokenOrder(state: StoreState, token: string, record: TokenRecord): void {
  const key = tokenKey(token)
  // Refresh insertion order so eviction always drops the oldest tracked token.
  state.order.delete(key)
  state.order.set(key, record)

  if (state.order.size > MAX_TRACKED_TOKENS) {
    state.order.delete(state.order.keys().next().value!)
  }
}

async function storeBearerToken(store: BearerTokenStore, sent: string | null, issued: string, seq: number, mutating: boolean): Promise<void> {
  const state = storeState(store)
  const tokenlessGet = sent === null && !mutating
  // Serialize get -> compare -> set per store so async stores (such as mobile
  // secure storage) cannot interleave check and write across concurrent answers.
  const run = state.tail.then(async () => {
    const current = await store.get()
    const currentRecord = current !== null ? state.order.get(tokenKey(current)) : undefined
    const shouldStore = current === sent
      || (currentRecord !== undefined && (
        (currentRecord.tokenlessGet && mutating)
        || (currentRecord.seq < seq && !(tokenlessGet && currentRecord.mutating))
      ))

    if (shouldStore) {
      await store.set(issued)
      recordTokenOrder(state, issued, { seq, mutating, tokenlessGet })
    }
  })

  // Never let a rejection poison later updates on this store.
  state.tail = run.catch(() => {})

  await run
}

/**
 * Say once, at startup, how json() sends requests. Only the options given
 * change, and passing one as undefined puts it back to its default.
 */
export function configureRequests(given: RequestOptions): void {
  // A misspelt option, such as axios's "baseURL", would otherwise do nothing.
  for (const key of Object.keys(given)) {
    if (!options.includes(key)) {
      throw new TypeError(`Keyring has no request option [${key}]. The options are ${options.join(', ')}.`)
    }
  }

  // Checked before anything is set, so a bad one changes nothing.
  const tokenOrigins = 'tokenOrigins' in given ? (given.tokenOrigins ?? []).map(exactOrigin) : null

  if ('baseUrl' in given) {
    settings.baseUrl = base(given.baseUrl)
  }

  if ('credentials' in given) {
    settings.credentials = given.credentials
  }

  if ('csrfCookie' in given) {
    settings.csrfCookie = given.csrfCookie || null
  }

  if ('fetch' in given) {
    settings.fetch = given.fetch
  }

  if (tokenOrigins !== null) {
    settings.tokenOrigins = tokenOrigins
  }

  if ('bearerToken' in given) {
    settings.bearerToken = given.bearerToken ?? null
  }
}

/**
 * Small JSON requests for the steps that aren't page visits (fetching
 * WebAuthn options, enrolling). Sends Laravel's XSRF cookie like Inertia does.
 * A GET can't have a body, so one given a body throws a TypeError.
 */
export async function json<T = any>(method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', url: string, body?: unknown, options: { signal?: AbortSignal } = {}): Promise<T> {
  if (method === 'GET' && body !== undefined) {
    throw new TypeError('A GET request can\'t have a body. Put its fields in the URL\'s query string.')
  }

  const target = locate(url)
  // A bearer request proves its session with the token, not the XSRF one.
  let token = target.trusted && settings.bearerToken === null ? xsrf() : null

  if (token === null && method !== 'GET' && settings.csrfCookie !== null && settings.bearerToken === null && target.trusted && typeof document !== 'undefined') {
    options.signal?.throwIfAborted()
    await csrfCookie()
    options.signal?.throwIfAborted()
    token = xsrf()

    // Laravel set it, but for a domain this page isn't on, so posting now
    // would only get a 419.
    if (token === null) {
      throw new KeyringRequestError(
        419,
        'The XSRF-TOKEN cookie was set, but this page can\'t read it. Set SESSION_DOMAIN to a domain the frontend and Laravel share.',
        {},
        {},
      )
    }
  }

  const response = await send(target, {
    method,
    signal: options.signal,
    headers: {
      'Content-Type': 'application/json',
      ...(token && { 'X-XSRF-TOKEN': token }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  })

  // An error page may not be JSON; the status still tells the story. A 2xx
  // answer other than 204/205 is expected to be JSON (a redirect to an HTML
  // page, for instance, shouldn't silently turn into {}).
  let data: any

  if (response.status === 204 || response.status === 205) {
    data = {}
  } else {
    try {
      data = await response.json()
    } catch (error) {
      if (options.signal?.aborted || (error instanceof DOMException && error.name === 'AbortError')) {
        throw error
      }

      if (!response.ok) {
        data = {}
      } else {
        throw new KeyringRequestError(response.status, 'Expected a JSON response', {}, {}, response.headers)
      }
    }
  }

  if (!response.ok) {
    throw new KeyringRequestError(response.status, data?.message ?? 'Request failed', data?.errors ?? {}, data, response.headers)
  }

  return data as T
}

/**
 * Why Keyring refused a request, from the `reason` beside `message` and
 * `errors` in its 422 and 429 answers. It doesn't change with the
 * wording, which an app may translate, so tell refusals apart by this.
 * It's open: a newer server may send a reason this package doesn't list,
 * so handle one you don't know as a plain refusal.
 */
export type RefusalReason =
  | 'invalid_credentials'
  | 'invalid_proof'
  | 'too_many_codes'
  | 'expired'
  | 'throttled'
  | 'account_locked'
  | 'factor_locked'
  | 'unavailable'
  | (string & {})

export class KeyringRequestError extends Error {
  /**
   * The answer's `X-CSRF-Error` header, the only one kept, so an error that's
   * logged or serialised carries none of the answer's cookies or tokens.
   * Empty for an error that had no answer, or no such header.
   */
  public headers: Headers = new Headers()

  constructor(
    public status: number,
    message: string,
    public errors: Record<string, string[]>,
    public data: any,
    /** The answer's headers, of which only `X-CSRF-Error` is kept. */
    headers?: Headers,
  ) {
    super(message)

    const csrfError = headers?.get(CSRF_ERROR_HEADER)
    if (csrfError != null) {
      this.headers.set(CSRF_ERROR_HEADER, csrfError)
    }
  }

  /**
   * Why Keyring refused, such as "throttled", or null for an error that
   * doesn't say, like a field that failed its rules.
   */
  get reason(): RefusalReason | null {
    return typeof this.data?.reason === 'string' ? this.data.reason as RefusalReason : null
  }
}

/**
 * The header Laravel for Go and Laravel for Rust send, as `token-mismatch`,
 * with the 403 that refuses a missing or mismatched CSRF token.
 */
export const CSRF_ERROR_HEADER = 'X-CSRF-Error'

/** Headers as fetch(), Inertia or an HTTP client of your own hands them over. */
export type ResponseHeaders = Headers | Record<string, string | string[] | null | undefined>

/**
 * Whether a response, or a KeyringRequestError, refused the request's CSRF
 * token, as when the session expired. Laravel answers 419; Laravel for Go
 * and Laravel for Rust answer 403 with `X-CSRF-Error: token-mismatch`. Any
 * other 403, such as an ability that was denied, isn't one.
 */
export function isCsrfMismatch(response: { status: number, headers?: ResponseHeaders | null } | null | undefined): boolean {
  if (response?.status === 419) {
    return true
  }

  if (response?.status !== 403 || !response.headers) {
    return false
  }

  return headerValue(response.headers, CSRF_ERROR_HEADER)?.trim().toLowerCase() === 'token-mismatch'
}

/** A header's value, whatever case its name is in. */
function headerValue(headers: ResponseHeaders, name: string): string | null {
  if (typeof (headers as Headers).get === 'function') {
    return (headers as Headers).get(name)
  }

  const bag = headers as Record<string, string | string[] | null | undefined>
  const key = Object.keys(bag).find(key => key.toLowerCase() === name.toLowerCase())
  const value = key === undefined ? null : bag[key]

  return (Array.isArray(value) ? value[0] : value) ?? null
}

/**
 * Fetch the CSRF cookie, once for however many requests are waiting on it.
 */
function csrfCookie(): Promise<void> {
  fetchingCsrfCookie ??= send(locate(settings.csrfCookie!), { method: 'GET' })
    .then((response) => {
      if (!response.ok) {
        throw new KeyringRequestError(response.status, 'Could not fetch the CSRF cookie', {}, {}, response.headers)
      }
    })
    .finally(() => {
      fetchingCsrfCookie = null
    })

  return fetchingCsrfCookie
}

async function send(target: Target, { headers, ...init }: Omit<RequestInit, 'headers'> & { headers?: Record<string, string> }): Promise<Response> {
  // Called on its own, not as settings.fetch(), since a browser's fetch
  // refuses to run with anything but the window as `this`.
  const request = settings.fetch ?? fetch
  // Read once, so the answer is stored in the same store it was asked from.
  const store = target.trusted ? settings.bearerToken : null
  const seq = ++requestSequence
  const bearer = store === null ? null : await store.get()

  const response = await request(target.url, {
    ...init,
    credentials: settings.credentials ?? (store === null && target.toBase && origin(settings.baseUrl) !== pageOrigin() ? 'include' : 'same-origin'),
    headers: {
      'Accept': 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
      ...(store !== null && { 'Keyring-Session': 'bearer' }),
      ...(bearer && { Authorization: `Bearer ${bearer}` }),
      ...headers,
    },
  })

  // A redirect fetch() followed somewhere else can't hand over a token.
  // Judged by where the answer came from whenever it says, not by
  // `redirected`, which a fetch other than the browser's may never set.
  // A fetch of the app's own that sends requests to an internal URL names
  // its origin in tokenOrigins.
  const landed = !response.url || locate(response.url).trusted || settings.tokenOrigins.includes(origin(response.url) ?? '')
  const issued = store === null || !landed ? null : response.headers.get(BEARER_TOKEN_HEADER)

  // Drop a token from a slower request once a request that started later (or an
  // external write of a new token) has already updated the store, while letting
  // later-started overlapping requests, swapped stores and independent SSR
  // request stores keep their tokens.
  if (store !== null && issued) {
    await storeBearerToken(store, bearer, issued, seq, (init.method ?? 'GET').toUpperCase() !== 'GET')
  }

  return response
}

/**
 * The baseUrl as an origin and an optional path, without a trailing slash.
 */
function base(value: string | null | undefined): string {
  if (!value) {
    return ''
  }

  let url: URL

  try {
    url = new URL(value)
  } catch {
    throw new TypeError(`Keyring's baseUrl must be an absolute URL, such as https://api.example.com, not [${value}].`)
  }

  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password || url.search || url.hash) {
    throw new TypeError(`Keyring's baseUrl must be an http or https URL without credentials, a query or a fragment, not [${value}].`)
  }

  return url.origin + url.pathname.replace(/\/+$/, '')
}

/**
 * A tokenOrigins entry as an origin: an http or https URL with nothing but
 * a scheme, host and port.
 */
function exactOrigin(value: string): string {
  const url = typeof value === 'string' && /^https?:\/\//i.test(value) ? parse(value, 'https://keyring.invalid') : null

  // Anything past the origin, credentials, a path, a query or a fragment,
  // shows in the full URL.
  if (url === null || url.href !== url.origin + '/') {
    throw new TypeError(`Each of Keyring's tokenOrigins must be an http or https origin, such as http://laravel.internal:8000, not [${value}].`)
  }

  return url.origin
}

/**
 * Where a request goes: the URL to fetch, whether it's to the baseUrl, and
 * whether it may carry the XSRF token.
 */
type Target = { url: string, toBase: boolean, trusted: boolean }

/** Whether a path goes to a trusted origin (the baseUrl or the page's own origin). */
export function isTrustedPath(url: string): boolean {
  const one = parse(url, 'https://one.keyring.invalid')
  const two = parse(url, 'https://two.keyring.invalid')
  const isPath = one !== null && two !== null && one.origin !== two.origin

  return isPath && locate(url).trusted
}

/**
 * Decided the way the browser will read the URL, not by how it looks:
 * "/\evil.test", " //evil.test" and "\thttps://evil.test" are all full URLs
 * to a browser. A path is one that lands on whatever origin it's resolved
 * against. It goes to the baseUrl when there is one, and to the page
 * otherwise. Only the page's own origin and the baseUrl's get the token.
 */
function locate(url: string): Target {
  const one = parse(url, 'https://one.keyring.invalid')
  const two = parse(url, 'https://two.keyring.invalid')
  const isPath = one !== null && two !== null && one.origin !== two.origin

  if (isPath && settings.baseUrl !== '') {
    return { url: settings.baseUrl + one.pathname + one.search + one.hash, toBase: true, trusted: true }
  }

  if (isPath) {
    // With no page, as when rendering on the server, a path has nowhere else
    // to go. With one, it goes where the document's base URL says.
    const page = documentBase()

    return { url, toBase: false, trusted: page === null || parse(url, page)?.origin === pageOrigin() }
  }

  // A non-path URL may still be scheme-relative ("//api.example.com/..."),
  // which fetch() resolves against the document's base URL (or page URL),
  // not necessarily https://. Check what fetch() will actually reach, and
  // pass the resolved URL once trusted so fetch() can't land elsewhere.
  const page = documentBase()
  const resolved = page !== null ? parse(url, page) : parseAbsolute(url)
  const target = resolved?.origin ?? null
  const toBase = target !== null && settings.baseUrl !== '' && target === origin(settings.baseUrl)
  const trusted = target !== null && target !== 'null' && (target === pageOrigin() || toBase)

  return { url: trusted && resolved !== null ? resolved.href : url, toBase, trusted }
}

function parse(url: string, base: string): URL | null {
  try {
    return new URL(url, base)
  } catch {
    return null
  }
}

function parseAbsolute(url: string): URL | null {
  try {
    return new URL(url)
  } catch {
    return null
  }
}

function documentBase(): string | null {
  if (typeof document !== 'undefined' && typeof document.baseURI === 'string' && document.baseURI !== '') {
    return document.baseURI
  }

  return typeof location !== 'undefined' && typeof location.href === 'string' && location.href !== '' ? location.href : pageOrigin()
}

function origin(url: string): string | null {
  return parse(url, 'https://keyring.invalid')?.origin ?? null
}

function pageOrigin(): string | null {
  return typeof location !== 'undefined' && typeof location.origin === 'string' ? location.origin : null
}

function xsrf(): string | null {
  if (typeof document === 'undefined') {
    return null
  }

  const match = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/)

  if (!match) {
    return null
  }

  try {
    return decodeURIComponent(match[1])
  } catch {
    return null
  }
}
