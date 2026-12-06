/**
 * A tiny OpenID Connect provider the contract apps sign in with, served by
 * the test run itself on 127.0.0.1. contract/bin/run-php and run-rust give
 * it a free port in KEYRING_CONTRACT_IDP, and each app configures a provider
 * named "contract" at that issuer (see contract/README.md). setup.ts starts
 * it.
 *
 * It publishes discovery, an ES256 key and a token endpoint that checks the
 * client's secret, the redirect URI and the PKCE verifier. Nobody types
 * anything at it: a test hands it the URL an app sent the browser to, with
 * the account to sign in as, and gets back the callback the browser would
 * be sent to.
 */

export const CLIENT_ID = 'keyring-contract'
export const CLIENT_SECRET = 'contract-secret'
export const PROVIDER = 'contract'

/** The provider's issuer, such as http://127.0.0.1:43210. */
export function issuer(): string {
  const url = process.env.KEYRING_CONTRACT_IDP

  if (!url) {
    throw new Error('Set KEYRING_CONTRACT_IDP to the fake identity provider\'s URL, or run bin/run-php.')
  }

  return url.replace(/\/+$/, '')
}

/** Who signs in at the provider, and how it answers. */
export interface Account {
  /** The account's "sub". */
  subject: string
  email?: string
  /**
   * When the user signed in there, in seconds, or null to leave auth_time
   * out. By default: now, on the browser's clock, when the request asked for
   * a new sign in, and otherwise a minute before.
   */
  authTime?: number | null
  /** The user said no on the consent page. */
  deny?: boolean
  /** Seconds the browser's clock runs ahead, so the token is current there. */
  clock?: number
  /** Claims to put in the ID token in place of Keyring's. */
  claims?: Record<string, unknown>
}

interface Grant {
  redirectUri: string
  challenge: string
  claims: Record<string, unknown>
  used: boolean
}

const grants = new Map<string, Grant>()
let keys: { signing: CryptoKey, jwk: JsonWebKey } | null = null

// Each run makes a key of its own, so its ID is new too. The bearer pass of
// contract/bin/run-* is a second run against the same app and provider URL,
// and an app that kept the first run's keys only reads them again for a key
// ID it hasn't seen: under the same ID, the new key's tokens are refused.
const KEY_ID = `contract-${crypto.randomUUID()}`

async function signingKey() {
  if (keys === null) {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
    const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey)

    keys = { signing: pair.privateKey, jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } }
  }

  return keys
}

function base64url(bytes: Uint8Array | string): string {
  return Buffer.from(bytes).toString('base64url')
}

async function sign(claims: Record<string, unknown>): Promise<string> {
  const { signing } = await signingKey()
  const header = base64url(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: KEY_ID }))
  const payload = base64url(JSON.stringify(claims))
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signing, new TextEncoder().encode(`${header}.${payload}`))

  return `${header}.${payload}.${base64url(new Uint8Array(signature))}`
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

async function token(request: Request): Promise<Response> {
  const form = new URLSearchParams(await request.text())
  let clientId = form.get('client_id')
  let secret = form.get('client_secret')
  const basic = request.headers.get('Authorization')

  if (basic?.startsWith('Basic ')) {
    const [id, password] = Buffer.from(basic.slice(6), 'base64').toString().split(':')
    clientId = decodeURIComponent((id ?? '').replaceAll('+', ' '))
    secret = decodeURIComponent((password ?? '').replaceAll('+', ' '))
  }

  if (clientId !== CLIENT_ID || secret !== CLIENT_SECRET) {
    return json({ error: 'invalid_client' }, 401)
  }

  const grant = grants.get(form.get('code') ?? '')
  const verifier = form.get('code_verifier') ?? ''
  const challenge = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))))

  if (form.get('grant_type') !== 'authorization_code' || grant === undefined || grant.used
    || grant.redirectUri !== form.get('redirect_uri') || grant.challenge !== challenge) {
    return json({ error: 'invalid_grant' }, 400)
  }

  grant.used = true

  return json({ access_token: crypto.randomUUID(), token_type: 'Bearer', expires_in: 300, id_token: await sign(grant.claims) })
}

/** Start the provider on its port. */
export function serve(): void {
  const url = new URL(issuer())

  // It doesn't keep the run going once the tests are done.
  Bun.serve({
    hostname: '127.0.0.1',
    port: Number(url.port),
    async fetch(request) {
      const path = new URL(request.url).pathname

      if (request.method === 'GET' && path === '/.well-known/openid-configuration') {
        return json({
          issuer: issuer(),
          authorization_endpoint: `${issuer()}/authorize`,
          token_endpoint: `${issuer()}/token`,
          jwks_uri: `${issuer()}/jwks`,
          response_types_supported: ['code'],
          subject_types_supported: ['public'],
          id_token_signing_alg_values_supported: ['ES256'],
          token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
          code_challenge_methods_supported: ['S256'],
          claims_parameter_supported: true,
        })
      }

      if (request.method === 'GET' && path === '/jwks') {
        return json({ keys: [{ ...(await signingKey()).jwk, kid: KEY_ID, alg: 'ES256', use: 'sig' }] })
      }

      if (request.method === 'POST' && path === '/token') {
        return token(request)
      }

      return json({ error: 'not_found' }, 404)
    },
  }).unref()
}

/**
 * Sign in at the provider from the URL an app sent the browser to, as the
 * account given, and answer with the path and query of the callback the
 * provider sends the browser back to. The URL has to be a request Keyring
 * would make: a code flow for this client, with state, nonce and an S256
 * PKCE challenge.
 */
export function signIn(authorizeUrl: string, account: Account): string {
  const url = new URL(authorizeUrl)
  const query = url.searchParams
  const redirectUri = query.get('redirect_uri') ?? ''
  const state = query.get('state') ?? ''

  if (url.origin + url.pathname !== `${issuer()}/authorize`) {
    throw new Error(`The app sent the browser to ${url.origin + url.pathname}, not the provider.`)
  }

  for (const [key, expected] of [['response_type', 'code'], ['client_id', CLIENT_ID], ['code_challenge_method', 'S256']]) {
    if (query.get(key) !== expected) {
      throw new Error(`The authorization request's ${key} is ${query.get(key)}, not ${expected}.`)
    }
  }

  if (!query.get('scope')?.split(' ').includes('openid') || state === '' || !query.get('nonce') || !query.get('code_challenge')) {
    throw new Error('The authorization request has no openid scope, state, nonce or PKCE challenge.')
  }

  const callback = new URL(redirectUri)

  if (account.deny) {
    callback.search = new URLSearchParams({ error: 'access_denied', state, iss: issuer() }).toString()

    return callback.pathname + callback.search
  }

  const now = Math.floor(Date.now() / 1000) + (account.clock ?? 0)
  const fresh = query.get('max_age') === '0' || query.get('prompt') === 'login'
  const authTime = account.authTime === undefined ? (fresh ? now : now - 60) : account.authTime
  const code = crypto.randomUUID()

  grants.set(code, {
    redirectUri,
    challenge: query.get('code_challenge') ?? '',
    used: false,
    claims: {
      iss: issuer(),
      sub: account.subject,
      aud: CLIENT_ID,
      iat: now,
      exp: now + 300,
      nonce: query.get('nonce'),
      ...(authTime === null ? {} : { auth_time: authTime }),
      ...(account.email === undefined ? {} : { email: account.email, email_verified: true }),
      amr: ['pwd'],
      ...account.claims,
    },
  })

  callback.search = new URLSearchParams({ code, state, iss: issuer() }).toString()

  return callback.pathname + callback.search
}
