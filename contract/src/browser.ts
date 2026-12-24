import { baseUrl } from './config'

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

/**
 * A cookie as the server set it. Only what the suite looks at is kept:
 * the jar is for one origin, and sends every cookie on every path, which
 * only the binding cookie of a provider that posts back is kept to.
 */
export interface Cookie {
  name: string
  value: string
  httpOnly: boolean
  secure: boolean
  sameSite: string | null
  path: string | null
  domain: string | null
}

/**
 * What came back: the status, the headers, the body read as JSON (null
 * when there's none or it isn't JSON), and the cookies this response set
 * or removed, by name.
 */
export interface Answer {
  status: number
  headers: Headers
  body: any
  set: Record<string, Cookie | null>
}

/**
 * The name of the header that runs a request at a later time: seconds
 * after now. Only the contract app reads it. See contract/README.md.
 */
export const CLOCK_HEADER = 'X-Keyring-Test-Clock'

/**
 * How a browser holds its session: Laravel's cookies, or a bearer token
 * (Keyring's bearer session tokens), as a frontend on another site or a
 * mobile app would. New browsers use KEYRING_CONTRACT_TRANSPORT's, cookies
 * by default.
 */
export type Transport = 'cookie' | 'bearer'

export function defaultTransport(): Transport {
  return process.env.KEYRING_CONTRACT_TRANSPORT === 'bearer' ? 'bearer' : 'cookie'
}

/**
 * For a test that only means something over cookies, such as one that
 * impersonates, which bearer clients are refused: skipped in the bearer
 * pass (contract/bin/bearer-files).
 */
export const cookiesOnly = defaultTransport() === 'cookie'

/** The response header a bearer client's new token comes back in. */
export const TOKEN_HEADER = 'Keyring-Session-Token'

/**
 * One simulated browser, as a headless frontend uses it: fetch() with its
 * cookies, asking for JSON, and sending the XSRF-TOKEN cookie back as the
 * X-XSRF-TOKEN header, as axios and the @keyringjs/keyring package do.
 * Redirects aren't followed, so a test sees them.
 *
 * Over the bearer transport it asks for a session token
 * (`Keyring-Session: bearer`), keeps each one it's given, sends it as
 * `Authorization: Bearer`, and sends no XSRF token. It still keeps the
 * cookies it's given, as a mobile app's cookie jar would, so a test sees
 * any session cookie that shouldn't be there.
 */
export class Browser {
  /** How many browsers there have been, to give each its own user agent. */
  static made = 0

  readonly cookies = new Map<string, Cookie>()

  /** How far this browser's requests run ahead of now, in seconds. */
  clock = 0

  /** The bearer token it holds, over the bearer transport. */
  token: string | null = null

  constructor(
    readonly base: string = baseUrl(),
    // A device of its own, to tell sessions apart in a list.
    readonly userAgent: string = `KeyringContract/1.0 (Browser ${++Browser.made})`,
    readonly transport: Transport = defaultTransport(),
  ) {}

  get(path: string, headers: Record<string, string> = {}): Promise<Answer> {
    return this.request('GET', path, undefined, headers)
  }

  post(path: string, body: unknown = {}, headers: Record<string, string> = {}): Promise<Answer> {
    return this.request('POST', path, body, headers)
  }

  patch(path: string, body: unknown = {}, headers: Record<string, string> = {}): Promise<Answer> {
    return this.request('PATCH', path, body, headers)
  }

  put(path: string, body: unknown = {}, headers: Record<string, string> = {}): Promise<Answer> {
    return this.request('PUT', path, body, headers)
  }

  delete(path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Answer> {
    return this.request('DELETE', path, body, headers)
  }

  /**
   * Send a request. Anything but a GET first loads the login page when the
   * browser has no XSRF-TOKEN cookie yet, as a frontend's first page load
   * would have, so it has a token to send.
   */
  async request(method: Method, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Answer> {
    if (this.transport === 'bearer') {
      return this.send(method, path, body, headers)
    }

    if (method !== 'GET' && !this.cookies.has('XSRF-TOKEN') && !('X-XSRF-TOKEN' in headers)) {
      await this.get('/login')
    }

    const token = this.cookies.get('XSRF-TOKEN')?.value

    return this.send(method, path, body, {
      ...(token !== undefined && { 'X-XSRF-TOKEN': decodeURIComponent(token) }),
      ...headers,
    })
  }

  /**
   * Send exactly this request, with no XSRF token unless the headers have one.
   */
  send(method: Method, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Answer> {
    return this.fetch(method, path, body === undefined ? undefined : JSON.stringify(body), {
      'Accept': 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
      ...(body !== undefined && { 'Content-Type': 'application/json' }),
      ...headers,
    })
  }

  /**
   * A page visit, as a browser makes one without JavaScript: it asks for
   * HTML, isn't an XMLHttpRequest, and posts a form's fields form-encoded,
   * with the XSRF token as the header (as a page's form would send it in
   * `_token`). `Referer` is the page the visit came from.
   */
  async visit(method: Method, path: string, form?: Record<string, string>, headers: Record<string, string> = {}): Promise<Answer> {
    if (method !== 'GET' && !this.cookies.has('XSRF-TOKEN') && this.transport === 'cookie') {
      await this.get('/login')
    }

    const token = this.cookies.get('XSRF-TOKEN')?.value

    return this.fetch(method, path, form === undefined ? undefined : new URLSearchParams(form).toString(), {
      'Accept': 'text/html,application/xhtml+xml',
      ...(form !== undefined && { 'Content-Type': 'application/x-www-form-urlencoded' }),
      ...(method !== 'GET' && token !== undefined && { 'X-XSRF-TOKEN': decodeURIComponent(token) }),
      ...headers,
    })
  }

  /**
   * A form posted from another site, as an identity provider posts the user
   * back: form-encoded, asking for HTML, with this browser's cookies and no
   * XSRF token.
   */
  postForm(path: string, form: Record<string, string>): Promise<Answer> {
    return this.fetch('POST', path, new URLSearchParams(form).toString(), {
      'Accept': 'text/html,application/xhtml+xml',
      'Content-Type': 'application/x-www-form-urlencoded',
    })
  }

  /**
   * An Inertia visit, as Inertia's client makes one: `X-Inertia`, asking
   * for HTML, as an XMLHttpRequest, a form's fields as JSON.
   */
  inertia(method: Method, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Answer> {
    return this.request(method, path, body, {
      'Accept': 'text/html, application/xhtml+xml',
      'X-Inertia': 'true',
      ...headers,
    })
  }

  protected async fetch(method: Method, path: string, body: string | undefined, headers: Record<string, string>): Promise<Answer> {
    const response = await fetch(this.base + path, {
      method,
      redirect: 'manual',
      headers: {
        'User-Agent': this.userAgent,
        ...(this.cookies.size > 0 && { Cookie: this.cookieHeader() }),
        ...(this.clock > 0 && { [CLOCK_HEADER]: String(this.clock) }),
        ...(this.transport === 'bearer' && { 'Keyring-Session': 'bearer' }),
        ...(this.transport === 'bearer' && this.token !== null && { Authorization: `Bearer ${this.token}` }),
        ...headers,
      },
      body,
    })

    const set = this.store(response.headers.getSetCookie())
    const token = response.headers.get(TOKEN_HEADER)

    if (this.transport === 'bearer' && token !== null) {
      this.token = token
    }
    const text = await response.text()
    let parsed: any = null

    try {
      parsed = text === '' ? null : JSON.parse(text)
    } catch {
      parsed = null
    }

    return { status: response.status, headers: response.headers, body: parsed, set }
  }

  /** Move this browser's clock on, for every request it sends from now. */
  travel(seconds: number): this {
    this.clock += seconds

    return this
  }

  /**
   * A second browser that holds a copy of this one's cookies and token, as
   * a stolen cookie or token would be: the same session, sent from
   * somewhere else.
   */
  copy(userAgent = this.userAgent): Browser {
    const copy = new Browser(this.base, userAgent, this.transport)

    for (const [name, cookie] of this.cookies) {
      copy.cookies.set(name, { ...cookie })
    }

    copy.clock = this.clock
    copy.token = this.token

    return copy
  }

  protected cookieHeader(): string {
    return [...this.cookies.values()].map(cookie => `${cookie.name}=${cookie.value}`).join('; ')
  }

  /**
   * Keep the cookies a response set, and drop the ones it expired.
   */
  protected store(headers: string[]): Record<string, Cookie | null> {
    const set: Record<string, Cookie | null> = {}

    for (const header of headers) {
      const [pair, ...attributes] = header.split(';').map(part => part.trim())
      const equals = pair.indexOf('=')
      const name = pair.slice(0, equals)
      const value = pair.slice(equals + 1)
      const attribute = (key: string) => attributes.find(part => part.toLowerCase().split('=')[0] === key)
      const maxAge = attribute('max-age')?.split('=')[1]
      const expires = attribute('expires')?.slice('expires='.length)

      const expired = value === ''
        || (maxAge !== undefined && Number(maxAge) <= 0)
        || (maxAge === undefined && expires !== undefined && Date.parse(expires) <= Date.now())

      if (expired) {
        this.cookies.delete(name)
        set[name] = null

        continue
      }

      const cookie: Cookie = {
        name,
        value,
        httpOnly: attribute('httponly') !== undefined,
        secure: attribute('secure') !== undefined,
        sameSite: attribute('samesite')?.split('=')[1]?.toLowerCase() ?? null,
        path: attribute('path')?.split('=')[1] ?? null,
        domain: attribute('domain')?.split('=')[1] ?? null,
      }

      this.cookies.set(name, cookie)
      set[name] = cookie
    }

    return set
  }
}
