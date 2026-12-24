import { AsyncLocalStorage } from 'node:async_hooks'
import { afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { enroll } from '../src/enroll'
import { configureRequests, isCsrfMismatch, json, KeyringRequestError } from '../src/http'
import { passkeyCredential } from '../src/login'
import { configureRoutes } from '../src/routes'
import { listSessions } from '../src/sessions'
import { standIn } from './browser'

// A frontend on app.example.com, unless a test says otherwise. Each request
// is recorded, and a test may answer one by its URL.
type Request = { url: string, method: string, credentials: RequestCredentials, headers: Record<string, string>, body: any }

let requests: Request[] = []
let answer: (url: string) => Response | Promise<Response>
let restore = () => {}

function record(url: string, init: RequestInit): Promise<Response> {
  requests.push({
    url,
    method: init.method!,
    credentials: init.credentials!,
    headers: init.headers as Record<string, string>,
    body: init.body === undefined ? undefined : JSON.parse(init.body as string),
  })

  return Promise.resolve(answer(url))
}

beforeEach(() => {
  requests = []
  answer = () => new Response('{}', { status: 200 })

  restore = standIn({
    location: { origin: 'https://app.example.com' },
    document: { cookie: 'XSRF-TOKEN=abc%3D' },
    fetch: record,
  })
})

// The settings are one object for the whole process, like the routes.
afterEach(() => {
  configureRequests({ baseUrl: null, credentials: undefined, csrfCookie: null, fetch: undefined, tokenOrigins: null, bearerToken: null })
  configureRoutes({ prefix: '' })
  restore()
})

describe('by default', () => {
  test('sends paths to the page\'s own origin, with its cookies and the xsrf token', async () => {
    await json('POST', '/user/password', { password: 'secret' })

    expect(requests[0]).toMatchObject({
      url: '/user/password',
      method: 'POST',
      credentials: 'same-origin',
      body: { password: 'secret' },
      headers: { 'Accept': 'application/json', 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest', 'X-XSRF-TOKEN': 'abc=' },
    })
  })

  test('refuses a get with a body, before sending anything', async () => {
    await expect(json('GET', '/users', { name: 'taylor' })).rejects.toThrow("A GET request can't have a body.")

    expect(requests).toEqual([])
  })

  test('keeps the xsrf token from a full url on another origin', async () => {
    await json('POST', 'https://elsewhere.example/hook')
    await json('POST', 'https://app.example.com/user/password')

    expect(requests[0].headers['X-XSRF-TOKEN']).toBeUndefined()
    expect(requests[1].headers['X-XSRF-TOKEN']).toBe('abc=')
  })

  test('sends no token when the url can\'t be read, or the page has no cookies to read', async () => {
    await json('POST', 'https://exa mple.com/x')

    delete (globalThis as any).document
    await json('POST', '/user/password')

    expect(requests.map(request => request.headers['X-XSRF-TOKEN'])).toEqual([undefined, undefined])
  })

  test('sends no token where the document\'s base url points a path at another origin', async () => {
    ;(document as any).baseURI = 'https://cdn.example/assets/'
    await json('POST', '/user/password')

    ;(document as any).baseURI = 'https://app.example.com/settings/'
    await json('POST', 'user/password')

    expect(requests.map(request => request.headers['X-XSRF-TOKEN'])).toEqual([undefined, 'abc='])
  })
})

describe('a refused csrf token', () => {
  test('is a 419, or a 403 that says so in x-csrf-error, whatever case the header is in', () => {
    expect(isCsrfMismatch({ status: 419 })).toBe(true)
    expect(isCsrfMismatch(new Response(null, { status: 403, headers: { 'X-CSRF-Error': 'token-mismatch' } }))).toBe(true)
    expect(isCsrfMismatch({ status: 403, headers: { 'x-csrf-error': 'token-mismatch' } })).toBe(true)
    expect(isCsrfMismatch({ status: 403, headers: { 'X-Csrf-Error': ['token-mismatch'] } })).toBe(true)
  })

  test('isn\'t any other 403, or the header on another status', () => {
    expect(isCsrfMismatch({ status: 403 })).toBe(false)
    expect(isCsrfMismatch({ status: 403, headers: {} })).toBe(false)
    expect(isCsrfMismatch(new Response(null, { status: 403 }))).toBe(false)
    expect(isCsrfMismatch({ status: 403, headers: { 'x-csrf-error': 'something-else' } })).toBe(false)
    expect(isCsrfMismatch({ status: 401, headers: { 'x-csrf-error': 'token-mismatch' } })).toBe(false)
    expect(isCsrfMismatch(null)).toBe(false)
  })

  test('is read from the error json() throws, which keeps the answer\'s headers', async () => {
    answer = () => new Response('{"message":"CSRF token mismatch."}', { status: 403, headers: { 'X-CSRF-Error': 'token-mismatch' } })
    const refused = await json('POST', '/login').catch(error => error)

    answer = () => new Response('{"message":"This action is unauthorized."}', { status: 403 })
    const denied = await json('POST', '/login').catch(error => error)

    expect(refused).toBeInstanceOf(KeyringRequestError)
    expect(refused.headers.get('x-csrf-error')).toBe('token-mismatch')
    expect(isCsrfMismatch(refused)).toBe(true)
    expect(isCsrfMismatch(denied)).toBe(false)
    expect(isCsrfMismatch(new KeyringRequestError(403, 'No.', {}, {}))).toBe(false)
  })

  test('keeps no header of the answer but x-csrf-error on the error, so it leaks no cookie or token', async () => {
    answer = () => new Response('{"message":"CSRF token mismatch."}', {
      status: 403,
      headers: { 'X-CSRF-Error': 'token-mismatch', 'Set-Cookie': 'laravel_session=secret', 'Keyring-Session-Token': 'secret' },
    })
    const refused = await json('POST', '/login').catch(error => error)

    answer = () => new Response('{"message":"No."}', { status: 500, headers: { 'Set-Cookie': 'laravel_session=secret' } })
    const failed = await json('POST', '/login').catch(error => error)

    expect([...refused.headers]).toEqual([['x-csrf-error', 'token-mismatch']])
    expect([...failed.headers]).toEqual([])
  })
})

// What a browser reads as a full URL to another origin, however much it
// looks like a path: backslashes count as slashes, and tabs, newlines and
// leading spaces are dropped.
describe('a url that only looks like a path', () => {
  const lookalikes = ['/\\evil.test/x', '\\\\evil.test/x', ' //evil.test/x', '/\t/evil.test/x', '\n//evil.test/x', '\thttps://evil.test/x', 'javascript:alert(1)']

  for (const baseUrl of [null, 'https://api.example.com']) {
    test(`gets no token, no csrf cookie and no cookies ${baseUrl ? 'with' : 'without'} a base url`, async () => {
      configureRequests({ baseUrl, csrfCookie: '/sanctum/csrf-cookie' })

      for (const url of lookalikes) {
        await json('POST', url)
      }

      document.cookie = ''

      for (const url of lookalikes) {
        await json('POST', url)
      }

      expect(requests.map(request => request.url)).toEqual([...lookalikes, ...lookalikes])
      expect(requests.map(request => request.headers['X-XSRF-TOKEN'])).toEqual(lookalikes.flatMap(() => [undefined, undefined]))
      expect(requests.map(request => request.credentials)).toEqual(lookalikes.flatMap(() => ['same-origin', 'same-origin']))
    })
  }
})

describe('with a base url', () => {
  test('sends every path there, after the route prefix, with the session cookie', async () => {
    configureRequests({ baseUrl: 'https://api.example.com/' })
    configureRoutes({ prefix: 'auth' })

    await listSessions()
    await json('GET', 'user/devices')

    expect(requests.map(({ url, credentials }) => ({ url, credentials }))).toEqual([
      { url: 'https://api.example.com/auth/user/sessions', credentials: 'include' },
      { url: 'https://api.example.com/user/devices', credentials: 'include' },
    ])
  })

  test('keeps the path it has', async () => {
    configureRequests({ baseUrl: 'https://example.com/backend//' })

    await passkeyCredential('passkey').catch(() => {})

    expect(requests[0].url).toBe('https://example.com/backend/login/passkey/options')
  })

  // OWASP ASVS 5.0.0, 1.2.2: a value put into a URL stays in its segment.
  test('keeps an encoded id in its own segment on the base url', async () => {
    configureRequests({ baseUrl: 'https://api.example.com' })

    await json('DELETE', '/user/sessions/9f2c%2F..%2F..%2Flogout')

    expect(new URL(requests[0].url).pathname).toBe('/user/sessions/9f2c%2F..%2F..%2Flogout')
  })

  test('sends the xsrf token to the base url, and not to another origin', async () => {
    configureRequests({ baseUrl: 'https://api.example.com' })

    await json('POST', '/login')
    await json('POST', 'https://api.example.com/logout')
    await json('POST', 'https://elsewhere.example/hook')
    await json('POST', '//elsewhere.example/hook')

    expect(requests.map(request => request.headers['X-XSRF-TOKEN'])).toEqual(['abc=', 'abc=', undefined, undefined])
  })

  test('sends cookies only to the base url, not to a full url elsewhere', async () => {
    configureRequests({ baseUrl: 'https://api.example.com' })

    await json('GET', 'https://elsewhere.example/feed')
    await json('GET', 'https://api.example.com/user/sessions')
    await json('GET', 'https://app.example.com/me')

    expect(requests.map(request => request.credentials)).toEqual(['same-origin', 'include', 'same-origin'])
  })

  test('stays same-origin when the base url is the page\'s own origin', async () => {
    configureRequests({ baseUrl: 'https://app.example.com' })

    await json('GET', '/user/sessions')

    expect(requests[0]).toMatchObject({ url: 'https://app.example.com/user/sessions', credentials: 'same-origin' })
  })

  test('sends cookies when rendering on the server, where there is no page', async () => {
    delete (globalThis as any).location
    configureRequests({ baseUrl: 'http://laravel.internal:8000' })

    await json('GET', '/user/sessions')

    expect(requests[0]).toMatchObject({ url: 'http://laravel.internal:8000/user/sessions', credentials: 'include' })
  })

  test('uses the credentials it\'s told to', async () => {
    configureRequests({ baseUrl: 'https://api.example.com', credentials: 'omit' })

    await json('GET', '/user/sessions')

    expect(requests[0].credentials).toBe('omit')
  })

  test('goes back to the page\'s origin once cleared', async () => {
    configureRequests({ baseUrl: 'https://api.example.com' })
    configureRequests({ baseUrl: null })

    await json('GET', '/user/sessions')

    expect(requests[0]).toMatchObject({ url: '/user/sessions', credentials: 'same-origin' })
  })

  test('refuses one that isn\'t an absolute http url', () => {
    for (const baseUrl of ['api.example.com', '/api', 'ftp://api.example.com', 'javascript:alert(1)', 'https://user:pass@api.example.com', 'https://api.example.com/?x=1', 'https://api.example.com/#x']) {
      expect(() => configureRequests({ baseUrl })).toThrow(TypeError)
    }
  })

  test('refuses an option it doesn\'t have, such as axios\'s spelling', () => {
    expect(() => configureRequests({ baseURL: 'https://api.example.com' } as any)).toThrow('no request option [baseURL]')
  })
})

describe('the csrf cookie', () => {
  beforeEach(() => {
    document.cookie = ''
    configureRequests({ baseUrl: 'https://api.example.com', csrfCookie: '/sanctum/csrf-cookie' })
    answer = (url) => {
      if (url.endsWith('/sanctum/csrf-cookie')) {
        document.cookie = 'XSRF-TOKEN=fresh'

        return new Response(null, { status: 204 })
      }

      return new Response('{}', { status: 200 })
    }
  })

  test('is fetched before the first post, and the token sent with it', async () => {
    await json('POST', '/login', { email: 'taylor@example.com' })
    await json('POST', '/logout')

    expect(requests.map(({ method, url, credentials }) => `${method} ${url} ${credentials}`)).toEqual([
      'GET https://api.example.com/sanctum/csrf-cookie include',
      'POST https://api.example.com/login include',
      'POST https://api.example.com/logout include',
    ])
    expect(requests[0].headers).toEqual({ 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' })
    expect(requests[1].headers['X-XSRF-TOKEN']).toBe('fresh')
  })

  test('is fetched once for requests made together', async () => {
    await Promise.all([json('POST', '/login'), json('PATCH', '/user/authenticators/a1'), json('DELETE', '/user/sessions')])

    expect(requests.filter(request => request.url.endsWith('/sanctum/csrf-cookie'))).toHaveLength(1)
    expect(requests.slice(1).map(request => request.headers['X-XSRF-TOKEN'])).toEqual(['fresh', 'fresh', 'fresh'])
  })

  test('is fetched again once the cookie has gone', async () => {
    await json('POST', '/login')
    document.cookie = ''
    await json('POST', '/login')

    expect(requests.filter(request => request.url.endsWith('/sanctum/csrf-cookie'))).toHaveLength(2)
  })

  test('isn\'t needed for a get, or once the cookie is there', async () => {
    await json('GET', '/user/sessions')
    document.cookie = 'XSRF-TOKEN=abc'
    await json('POST', '/login')

    expect(requests.map(request => request.url)).toEqual(['https://api.example.com/user/sessions', 'https://api.example.com/login'])
  })

  test('says so when it was set for a domain this page can\'t read, rather than posting for a 419', async () => {
    answer = () => new Response(null, { status: 204 })

    const error = await json('POST', '/login').catch(error => error)

    expect(error).toBeInstanceOf(KeyringRequestError)
    expect(error.status).toBe(419)
    expect(error.message).toContain('SESSION_DOMAIN')
    expect(requests.map(request => request.url)).toEqual(['https://api.example.com/sanctum/csrf-cookie'])
  })

  test('isn\'t fetched for a request to another origin', async () => {
    await json('POST', 'https://elsewhere.example/hook')

    expect(requests.map(request => request.url)).toEqual(['https://elsewhere.example/hook'])
  })

  test('isn\'t fetched on the server, where there are no cookies to read', async () => {
    delete (globalThis as any).document

    await json('POST', '/login')

    expect(requests.map(request => request.url)).toEqual(['https://api.example.com/login'])
  })

  test('throws with the status when it can\'t be fetched, and tries again next time', async () => {
    answer = () => new Response('', { status: 500 })

    const error = await enroll('passkey').catch(error => error)

    expect(error).toBeInstanceOf(KeyringRequestError)
    expect(error.status).toBe(500)
    expect(requests).toHaveLength(1)

    await json('POST', '/login').catch(() => {})

    expect(requests.map(request => request.url)).toEqual([
      'https://api.example.com/sanctum/csrf-cookie',
      'https://api.example.com/sanctum/csrf-cookie',
    ])
  })
})

describe('a fetch of its own', () => {
  test('is used for every request, on its own rather than as a method', async () => {
    const seen: Array<{ self: unknown, url: string }> = []

    configureRequests({
      baseUrl: 'https://api.example.com',
      csrfCookie: '/sanctum/csrf-cookie',
      fetch: function (this: unknown, url, init) {
        seen.push({ self: this, url })
        document.cookie = 'XSRF-TOKEN=fresh'

        return record(url, init)
      },
    })
    document.cookie = ''

    await json('POST', '/login')

    expect(seen).toEqual([
      { self: undefined, url: 'https://api.example.com/sanctum/csrf-cookie' },
      { self: undefined, url: 'https://api.example.com/login' },
    ])
  })

  test('is dropped again when set to undefined', async () => {
    const own: string[] = []

    configureRequests({ fetch: async (url) => {
      own.push(url)

      return new Response('{}')
    } })
    await json('GET', '/a')
    configureRequests({ fetch: undefined })
    await json('GET', '/b')

    expect(own).toEqual(['/a'])
    expect(requests.map(request => request.url)).toEqual(['/b'])
  })
})

describe('a bearer token', () => {
  function store(initial: string | null = null) {
    const kept = { token: initial, stored: [] as string[] }

    return {
      kept,
      store: {
        get: async () => kept.token,
        set: (token: string) => {
          kept.token = token
          kept.stored.push(token)
        },
      },
    }
  }

  test('asks for a token, keeps the one it\'s given, and sends it after', async () => {
    const { kept, store: bearerToken } = store()
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken })
    answer = () => new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'first' } })

    await json('GET', '/login')
    answer = () => new Response('{}', { status: 200 })
    await json('POST', '/login', { email: 'taylor@example.com' })

    expect(requests[0].headers['Keyring-Session']).toBe('bearer')
    expect(requests[0].headers.Authorization).toBeUndefined()
    expect(requests[1].headers.Authorization).toBe('Bearer first')
    expect(kept.stored).toEqual(['first'])
  })

  test('sends no xsrf token, fetches no csrf cookie, and no cookies across origins', async () => {
    configureRequests({ baseUrl: 'https://api.example.net', csrfCookie: '/sanctum/csrf-cookie', bearerToken: store('held').store })

    await json('POST', '/user/password', { password: 'secret' })

    expect(requests).toHaveLength(1)
    expect(requests[0].credentials).toBe('same-origin')
    expect(requests[0].headers['X-XSRF-TOKEN']).toBeUndefined()
    expect(requests[0].headers.Authorization).toBe('Bearer held')
  })

  test('takes a rotated token from an error answer too', async () => {
    const { kept, store: bearerToken } = store('old')
    configureRequests({ bearerToken })
    answer = () => new Response('{"message":"Signed out."}', { status: 401, headers: { 'Keyring-Session-Token': 'new' } })

    await expect(json('GET', '/user/sessions')).rejects.toThrow('Signed out.')

    expect(kept.token).toBe('new')
  })

  test('never sends the token to another origin', async () => {
    const { kept, store: bearerToken } = store('held')
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken })
    answer = () => new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'planted' } })

    await json('POST', 'https://elsewhere.example/hook')

    expect(requests[0].headers.Authorization).toBeUndefined()
    expect(requests[0].headers['Keyring-Session']).toBeUndefined()
    expect(kept.token).toBe('held')
  })

  test('keeps no token from an answer a redirect brought from elsewhere', async () => {
    const { kept, store: bearerToken } = store('held')
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken })
    const redirected = (url: string) => {
      const response = new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'planted' } })
      Object.defineProperty(response, 'redirected', { value: true })
      Object.defineProperty(response, 'url', { value: url })

      return response
    }

    answer = () => redirected('https://elsewhere.example/landing')
    await json('GET', '/login')
    expect(kept.token).toBe('held')

    answer = () => redirected('https://api.example.net/login')
    await json('GET', '/login')
    expect(kept.token).toBe('planted')
  })

  test('keeps no token from an answer from elsewhere, even one not marked redirected', async () => {
    const { kept, store: bearerToken } = store('held')
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken })
    const from = (url: string) => {
      const response = new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'planted' } })
      Object.defineProperty(response, 'url', { value: url })

      return response
    }

    answer = () => from('https://elsewhere.example/landing')
    await json('GET', '/login')
    expect(kept.token).toBe('held')

    answer = () => from('https://api.example.net/login')
    await json('GET', '/login')
    expect(kept.token).toBe('planted')
  })

  test('keeps a token from an internal url a fetch of the app\'s own sends to only once its origin is named', async () => {
    const { kept, store: bearerToken } = store('held')
    const from = (url: string, redirected = false, token = 'issued') => {
      const response = new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': token } })
      Object.defineProperty(response, 'url', { value: url })
      Object.defineProperty(response, 'redirected', { value: redirected })

      return response
    }
    // As the docs' server rendering suggests: the baseUrl's requests go to
    // an internal URL.
    configureRequests({
      baseUrl: 'https://api.example.net',
      bearerToken,
      fetch: (url, init) => record(url.replace('https://api.example.net', 'http://laravel.internal:8000'), init),
    })
    answer = (url) => from(url)

    await json('GET', '/login')
    expect(requests[0].url).toBe('http://laravel.internal:8000/login')
    expect(kept.token).toBe('held')

    configureRequests({ tokenOrigins: ['http://laravel.internal:8000/'] })
    await json('GET', '/login')
    expect(requests[1].headers.Authorization).toBe('Bearer held')
    expect(kept.token).toBe('issued')

    // A redirect from there to elsewhere still hands over nothing.
    answer = () => from('https://elsewhere.example/landing', true)
    await json('GET', '/login')
    expect(kept.stored).toEqual(['issued'])

    // The origin alone: the token still goes nowhere new.
    await json('POST', 'http://laravel.internal:8000/hook')
    expect(requests[3].headers.Authorization).toBeUndefined()

    configureRequests({ tokenOrigins: null })
    answer = (url) => from(url, false, 'later')
    await json('GET', '/login')
    expect(kept.token).toBe('issued')
  })

  test('takes only http or https origins as tokenOrigins', () => {
    for (const value of ['laravel.internal:8000', 'ftp://laravel.internal', 'http://laravel.internal/api', 'http://user:secret@laravel.internal', 'http://laravel.internal?x=1', 'http://laravel.internal#here', '/api', 42 as unknown as string]) {
      expect(() => configureRequests({ tokenOrigins: [value] })).toThrow(TypeError)
    }

    expect(() => configureRequests({ tokenOrigins: ['https://LARAVEL.internal:443', 'http://127.0.0.1:8001'] })).not.toThrow()
  })

  test('changes nothing when tokenOrigins is refused', async () => {
    expect(() => configureRequests({ baseUrl: 'https://api.example.net', tokenOrigins: ['not an origin'] })).toThrow(TypeError)

    await json('GET', '/user/sessions')

    expect(requests[0].url).toBe('/user/sessions')
  })

  test('goes back to cookies with null', async () => {
    configureRequests({ bearerToken: store('held').store })
    configureRequests({ bearerToken: null })

    await json('POST', '/user/password')

    expect(requests[0].headers.Authorization).toBeUndefined()
    expect(requests[0].headers['X-XSRF-TOKEN']).toBe('abc=')
  })

  test('does not let a slower response overwrite a newer bearer token', async () => {
    const { kept, store: bearerToken } = store()
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken })

    let finishFirst!: (response: Response) => void
    let call = 0
    answer = () => {
      call++

      if (call === 1) {
        return new Promise<Response>((resolve) => {
          finishFirst = resolve
        })
      }

      return new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'authed' } })
    }

    const slow = json('GET', '/login/passkey/options')
    await json('POST', '/login', { email: 'taylor@example.com' })
    finishFirst(new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'guest' } }))
    await slow

    expect(kept.token).toBe('authed')
    expect(kept.stored).toEqual(['authed'])
  })

  test('still keeps a later request\'s bearer token when an earlier overlapping one lands first', async () => {
    const { kept, store: bearerToken } = store()
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken })

    let finishLogin!: (response: Response) => void
    let call = 0
    answer = () => {
      call++

      if (call === 1) {
        return new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'guest' } })
      }

      return new Promise<Response>((resolve) => {
        finishLogin = resolve
      })
    }

    const options = json('GET', '/login/passkey/options')
    const login = json('POST', '/login', { email: 'taylor@example.com' })
    await options
    finishLogin(new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'authed' } }))
    await login

    expect(kept.token).toBe('authed')
    expect(kept.stored).toEqual(['guest', 'authed'])
  })

  test('lets a mutating sign-in beat a later-started tokenless GET in both landing orders', async () => {
    // Order 1: POST /login starts first, GET /options starts second and lands first.
    {
      const { kept, store: bearerToken } = store()
      configureRequests({ baseUrl: 'https://api.example.net', bearerToken })

      let finishLogin!: (response: Response) => void
      let call = 0
      answer = () => {
        call++

        if (call === 1) {
          return new Promise<Response>((resolve) => {
            finishLogin = resolve
          })
        }

        return new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'guest' } })
      }

      const login = json('POST', '/login', { email: 'taylor@example.com' })
      await json('GET', '/login/passkey/options')
      finishLogin(new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'authed' } }))
      await login

      expect(kept.token).toBe('authed')
      expect(kept.stored).toEqual(['guest', 'authed'])
    }

    // Order 2: POST /login starts first and lands first, later-started tokenless GET lands second.
    {
      const { kept, store: bearerToken } = store()
      configureRequests({ baseUrl: 'https://api.example.net', bearerToken })

      let finishOptions!: (response: Response) => void
      let call = 0
      answer = () => {
        call++

        if (call === 1) {
          return new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'authed' } })
        }

        return new Promise<Response>((resolve) => {
          finishOptions = resolve
        })
      }

      const login = json('POST', '/login', { email: 'taylor@example.com' })
      const options = json('GET', '/login/passkey/options')
      await login
      finishOptions(new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'guest' } }))
      await options

      expect(kept.token).toBe('authed')
      expect(kept.stored).toEqual(['authed'])
    }
  })

  test('keeps tokens for independent logical stores behind one bearerToken object (such as SSR)', async () => {
    const visitors = { a: null as string | null, b: null as string | null }
    let active: 'a' | 'b' = 'a'
    const sharedStore = {
      get: () => visitors[active],
      set: (token: string) => {
        visitors[active] = token
      },
    }
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken: sharedStore })

    let finishA!: (response: Response) => void
    let call = 0
    answer = () => {
      call++

      if (call === 1) {
        return new Promise<Response>((resolve) => {
          finishA = resolve
        })
      }

      return new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'token-b' } })
    }

    active = 'a'
    const reqA = json('GET', '/login')
    active = 'b'
    await json('POST', '/login', { email: 'b@example.com' })

    active = 'a'
    finishA(new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'token-a' } }))
    await reqA

    expect(visitors).toEqual({ a: 'token-a', b: 'token-b' })
  })

  test('keeps an in-flight token when configureRequests is called again with the same store', async () => {
    const { kept, store: bearerToken } = store()
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken })

    let finish!: (response: Response) => void
    answer = () => new Promise<Response>((resolve) => {
      finish = resolve
    })

    const inflight = json('POST', '/login', { email: 'taylor@example.com' })
    await Promise.resolve()
    configureRequests({ bearerToken })
    finish(new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'authed' } }))
    await inflight

    expect(kept.token).toBe('authed')
    expect(kept.stored).toEqual(['authed'])
  })

  test('serializes check-and-set so an async store cannot race when responses land close together', async () => {
    const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))
    const kept = { token: null as string | null, stored: [] as string[] }
    const asyncStore = {
      get: async () => {
        await delay(10)

        return kept.token
      },
      set: async (token: string) => {
        await delay(10)
        kept.token = token
        kept.stored.push(token)
      },
    }
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken: asyncStore })

    let finishOptions!: (response: Response) => void
    let finishLogin!: (response: Response) => void
    let call = 0
    answer = () => {
      call++

      return new Promise<Response>((resolve) => {
        if (call === 1) {
          finishOptions = resolve
        } else {
          finishLogin = resolve
        }
      })
    }

    const options = json('GET', '/login/passkey/options')
    const login = json('POST', '/login', { email: 'taylor@example.com' })
    await delay(25)

    // Login lands first; options lands 2ms later while login's async get() is still pending.
    finishLogin(new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'authed' } }))
    await delay(2)
    finishOptions(new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'guest' } }))

    await Promise.all([options, login])

    expect(kept.token).toBe('authed')
    expect(kept.stored).toEqual(['authed'])
  })

  test('keeps tokens apart across overlapping AsyncLocalStorage renders behind one store', async () => {
    const visitor = new AsyncLocalStorage<{ token: string | null }>()
    configureRequests({
      baseUrl: 'https://api.example.net',
      bearerToken: {
        get: () => visitor.getStore()?.token ?? null,
        set: (issued) => {
          const current = visitor.getStore()

          if (current) {
            current.token = issued
          }
        },
      },
    })

    let finishA!: (response: Response) => void
    let call = 0
    answer = () => {
      call++

      if (call === 1) {
        return new Promise<Response>((resolve) => {
          finishA = resolve
        })
      }

      return new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'visitor-b' } })
    }

    const storeA = { token: null as string | null }
    const storeB = { token: null as string | null }

    const reqA = visitor.run(storeA, () => json('GET', '/login'))
    await visitor.run(storeB, () => json('POST', '/login', { email: 'b@example.com' }))

    finishA(new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'visitor-a' } }))
    await reqA

    expect(storeA.token).toBe('visitor-a')
    expect(storeB.token).toBe('visitor-b')
  })

  test('writes an in-flight token to the store it was asked from even if configureRequests swaps stores', async () => {
    const first = store()
    const second = store()
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken: first.store })

    let finish!: (response: Response) => void
    answer = () => new Promise<Response>((resolve) => {
      finish = resolve
    })

    const inflight = json('POST', '/login', { email: 'taylor@example.com' })
    await Promise.resolve()
    configureRequests({ bearerToken: second.store })
    finish(new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'for-first' } }))
    await inflight

    expect(first.kept.token).toBe('for-first')
    expect(second.kept.token).toBeNull()
  })

  test('does not poison later token updates when store.set rejects once', async () => {
    const kept = { token: null as string | null, stored: [] as string[] }
    let failNext = true
    configureRequests({
      baseUrl: 'https://api.example.net',
      bearerToken: {
        get: () => kept.token,
        set: async (token: string) => {
          if (failNext) {
            failNext = false
            throw new Error('storage full')
          }
          kept.token = token
          kept.stored.push(token)
        },
      },
    })

    answer = () => new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'first' } })
    await expect(json('GET', '/login')).rejects.toThrow('storage full')
    expect(kept.token).toBeNull()

    answer = () => new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': 'second' } })
    await json('POST', '/login', { email: 'taylor@example.com' })
    expect(kept.token).toBe('second')
    expect(kept.stored).toEqual(['second'])
  })

  test('does not trust protocol-relative URLs resolved to http on an http page or base URI', async () => {
    const { kept, store: bearerToken } = store('held')
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken })
    const restoreHttp = standIn({
      location: { origin: 'http://app.example.test', href: 'http://app.example.test/login' },
      document: { cookie: 'XSRF-TOKEN=abc%3D', baseURI: 'http://app.example.test/login' },
    })

    try {
      await json('POST', '//api.example.net/hook')
      await json('POST', '/\\api.example.net/hook')
    } finally {
      restoreHttp()
    }

    expect(requests[0].headers.Authorization).toBeUndefined()
    expect(requests[0].headers['Keyring-Session']).toBeUndefined()
    expect(requests[1].headers.Authorization).toBeUndefined()
    expect(kept.token).toBe('held')

    const restoreBase = standIn({
      location: { origin: 'https://app.example.test', href: 'https://app.example.test/login' },
      document: { cookie: 'XSRF-TOKEN=abc%3D', baseURI: 'http://app.example.test/' },
    })

    try {
      configureRequests({ baseUrl: null, bearerToken: null })
      await json('POST', '//app.example.test/hook')
    } finally {
      restoreBase()
    }

    expect(requests[2].headers['X-XSRF-TOKEN']).toBeUndefined()
  })

  test('ignores a malformed XSRF-TOKEN cookie instead of throwing URIError', async () => {
    const restoreBadCookie = standIn({ document: { cookie: 'XSRF-TOKEN=%ZZ' } })

    try {
      await json('POST', '/user/password')
    } finally {
      restoreBadCookie()
    }

    expect(requests[0].headers['X-XSRF-TOKEN']).toBeUndefined()
  })

  test('throws KeyringRequestError when a 200 response is not JSON', async () => {
    answer = () => new Response('<html>Dashboard</html>', { status: 200, headers: { 'Content-Type': 'text/html' } })

    await expect(json('GET', '/auth/github/redirect')).rejects.toMatchObject({ status: 200, message: 'Expected a JSON response' })
  })

  test('rethrows AbortError when reading the response body is aborted', async () => {
    const controller = new AbortController()
    answer = () => ({
      ok: true,
      status: 200,
      url: 'https://app.example.com/login/passkey/options',
      redirected: false,
      headers: new Headers(),
      json: async () => {
        controller.abort()
        throw new DOMException('The operation was aborted.', 'AbortError')
      },
    } as unknown as Response)

    await expect(json('GET', '/login/passkey/options', undefined, { signal: controller.signal })).rejects.toMatchObject({ name: 'AbortError' })
  })

  test('bounds tracked token fingerprints per store and still keeps newer tokens', async () => {
    const { kept, store: bearerToken } = store()
    configureRequests({ baseUrl: 'https://api.example.net', bearerToken })

    let n = 0
    answer = () => new Response('{}', { status: 200, headers: { 'Keyring-Session-Token': `tok-${++n}` } })

    for (let i = 0; i < 1030; i++) {
      await json('GET', '/login')
    }

    expect(kept.token).toBe('tok-1030')
  })

  test('resolves absolute URLs on the server without location or document, and leaves scheme-relative ones untrusted', async () => {
    const savedLocation = (globalThis as any).location
    const savedDocument = (globalThis as any).document
    delete (globalThis as any).location
    delete (globalThis as any).document

    try {
      const { store: bearerToken } = store('held')
      configureRequests({ baseUrl: 'https://api.example.net', bearerToken })

      await json('GET', 'https://api.example.net/me')
      await json('GET', '//api.example.net/me')
    } finally {
      ;(globalThis as any).location = savedLocation
      ;(globalThis as any).document = savedDocument
    }

    expect(requests[0].headers.Authorization).toBe('Bearer held')
    expect(requests[1].headers.Authorization).toBeUndefined()
  })
})
