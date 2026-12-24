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
 * be sent to. Asked with response_mode=form_post, that's what it would post
 * there, in the query string, for the test to post.
 *
 * Under /apple it's a stand-in for Sign in with Apple, which each app
 * configures with its "apple" driver as "contract-apple", at that issuer:
 * no PKCE, a client secret the app signs with the key in
 * KEYRING_CONTRACT_APPLE_KEY, which it checks, Apple's scopes and form
 * post, and server-to-server notifications signed with its key.
 */

export const CLIENT_ID = 'keyring-contract'
export const CLIENT_SECRET = 'contract-secret'
export const PROVIDER = 'contract'

/**
 * The same provider, configured to post the user back
 * (response_mode=form_post), as Apple does.
 */
export const POSTING_PROVIDER = 'contract-post'

/** The stand-in for Sign in with Apple, at appleIssuer(). */
export const APPLE_PROVIDER = 'contract-apple'
/** Its Services ID, the app's client ID. */
export const APPLE_CLIENT_ID = 'com.keyring.contract.web'
/** The primary App ID's bundle ID, in the app's notification_audiences. */
export const APPLE_APP_ID = 'com.keyring.contract'
export const APPLE_TEAM_ID = 'CONTRACT01'
export const APPLE_KEY_ID = 'CONTRACTK1'

/** The stand-in for Apple's issuer, such as http://127.0.0.1:43210/apple. */
export function appleIssuer(): string {
  return `${issuer()}/apple`
}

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

/** The stand-in for Apple: whether its keys answer a 503, and the refresh tokens it gave and was asked to revoke. */
export const apple = { keysDown: false, refreshTokens: [] as string[], revoked: [] as string[] }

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

async function sign(claims: Record<string, unknown>, kid = KEY_ID, key?: CryptoKey): Promise<string> {
  const signing = key ?? (await signingKey()).signing
  const header = base64url(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid }))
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

/**
 * Whether the app signed this client secret as Apple asks: an ES256 JWT
 * with the team's key ID, from the team, for the Services ID, for Apple,
 * current, and signed with the key in KEYRING_CONTRACT_APPLE_KEY.
 */
async function appleSecret(secret: string | null): Promise<boolean> {
  const [header, payload, signature] = (secret ?? '').split('.')
  const path = process.env.KEYRING_CONTRACT_APPLE_KEY

  if (header === undefined || payload === undefined || signature === undefined || !path) {
    return false
  }

  const { createPrivateKey, createPublicKey, verify } = await import('node:crypto')
  const key = createPublicKey(createPrivateKey(await Bun.file(path).text()))
  const signed = verify('sha256', Buffer.from(`${header}.${payload}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'))
  const head = JSON.parse(Buffer.from(header, 'base64url').toString())
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString())
  const now = Math.floor(Date.now() / 1000)

  return signed && head.alg === 'ES256' && head.kid === APPLE_KEY_ID && claims.iss === APPLE_TEAM_ID
    && claims.sub === APPLE_CLIENT_ID && claims.aud === appleIssuer() && claims.exp > now - 3600 && claims.iat <= now + 3600
}

/** Apple's token endpoint: the secret in the form, and no PKCE verifier. */
async function appleToken(request: Request): Promise<Response> {
  const form = new URLSearchParams(await request.text())

  if (form.get('client_id') !== APPLE_CLIENT_ID || !(await appleSecret(form.get('client_secret')))) {
    return json({ error: 'invalid_client' }, 400)
  }

  const grant = grants.get(form.get('code') ?? '')

  if (form.get('grant_type') !== 'authorization_code' || grant === undefined || grant.used
    || grant.redirectUri !== form.get('redirect_uri') || grant.challenge !== '' || form.has('code_verifier')) {
    return json({ error: 'invalid_grant' }, 400)
  }

  grant.used = true
  const refresh = `contract-refresh-${crypto.randomUUID()}`
  apple.refreshTokens.push(refresh)

  return json({ access_token: crypto.randomUUID(), token_type: 'Bearer', expires_in: 3600, refresh_token: refresh, id_token: await sign(grant.claims) })
}

/** Apple's revocation endpoint. */
async function appleRevoke(request: Request): Promise<Response> {
  const form = new URLSearchParams(await request.text())

  if (form.get('client_id') !== APPLE_CLIENT_ID || !(await appleSecret(form.get('client_secret')))) {
    return json({ error: 'invalid_client' }, 400)
  }

  apple.revoked.push(form.get('token') ?? '')

  return new Response(null, { status: 200 })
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

      if (request.method === 'GET' && path === '/apple/.well-known/openid-configuration') {
        return json({
          issuer: appleIssuer(),
          authorization_endpoint: `${appleIssuer()}/auth/authorize`,
          token_endpoint: `${appleIssuer()}/auth/token`,
          revocation_endpoint: `${appleIssuer()}/auth/revoke`,
          jwks_uri: `${appleIssuer()}/auth/keys`,
          response_types_supported: ['code'],
          response_modes_supported: ['query', 'fragment', 'form_post'],
          subject_types_supported: ['pairwise'],
          id_token_signing_alg_values_supported: ['ES256'],
          scopes_supported: ['openid', 'email', 'name'],
          token_endpoint_auth_methods_supported: ['client_secret_post'],
        })
      }

      if (request.method === 'GET' && path === '/apple/auth/keys') {
        return apple.keysDown
          ? json({ error: 'unavailable' }, 503)
          : json({ keys: [{ ...(await signingKey()).jwk, kid: KEY_ID, alg: 'ES256', use: 'sig' }] })
      }

      if (request.method === 'POST' && path === '/apple/auth/token') {
        return appleToken(request)
      }

      if (request.method === 'POST' && path === '/apple/auth/revoke') {
        return appleRevoke(request)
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

/** Who signs in at the stand-in for Apple. */
export interface AppleAccount {
  subject: string
  /** Left out, the ID token has no address. */
  email?: string
  /**
   * What Apple posts as "user" on the user's first sign in with the app:
   * their name, and the address they chose to share.
   */
  user?: { name?: { firstName?: string, lastName?: string }, email?: string }
  /** Seconds the browser's clock runs ahead, so the token is current there. */
  clock?: number
}

/**
 * Sign in at the stand-in for Apple from the URL an app sent the browser
 * to, and answer with what Apple would post back: the callback's path, and
 * its fields. The URL has to be a request Keyring makes of Apple: a code
 * flow for the Services ID, with Apple's scopes, a form post, state and a
 * nonce, and no PKCE.
 */
export function signInWithApple(authorizeUrl: string, account: AppleAccount): { path: string, fields: Record<string, string> } {
  const url = new URL(authorizeUrl)
  const query = url.searchParams
  const redirectUri = query.get('redirect_uri') ?? ''
  const state = query.get('state') ?? ''

  if (url.origin + url.pathname !== `${appleIssuer()}/auth/authorize`) {
    throw new Error(`The app sent the browser to ${url.origin + url.pathname}, not Apple.`)
  }

  for (const [key, expected] of [['response_type', 'code'], ['client_id', APPLE_CLIENT_ID], ['response_mode', 'form_post'], ['scope', 'name email']]) {
    if (query.get(key) !== expected) {
      throw new Error(`The authorization request's ${key} is ${query.get(key)}, not ${expected}.`)
    }
  }

  if (state === '' || !query.get('nonce') || query.has('code_challenge') || query.has('code_challenge_method')) {
    throw new Error('The authorization request has no state or nonce, or a PKCE challenge Apple doesn\'t take.')
  }

  const now = Math.floor(Date.now() / 1000) + (account.clock ?? 0)
  const code = crypto.randomUUID()

  grants.set(code, {
    redirectUri,
    challenge: '',
    used: false,
    claims: {
      iss: appleIssuer(),
      aud: APPLE_CLIENT_ID,
      exp: now + 600,
      iat: now,
      sub: account.subject,
      nonce: query.get('nonce'),
      c_hash: base64url(crypto.getRandomValues(new Uint8Array(16))),
      ...(account.email === undefined ? {} : { email: account.email, email_verified: 'true', is_private_email: 'false' }),
      auth_time: now - 60,
      nonce_supported: true,
    },
  })

  return {
    path: new URL(redirectUri).pathname,
    fields: { code, state, ...(account.user === undefined ? {} : { user: JSON.stringify(account.user) }) },
  }
}

/** How a notification from the stand-in for Apple is made. */
export interface AppleNotification {
  /** The user it's about. */
  subject: string
  /** Its "aud": the Services ID by default. */
  audience?: string
  /** Seconds ahead of now when Apple issued the notification. */
  clock?: number
  /** When it happened, in milliseconds, as Apple sends it: the issue time by default. */
  eventTime?: number
  /** The key ID it names: the published key's by default. */
  kid?: string
  /** Signed with a key nobody published. */
  forged?: boolean
}

/**
 * A server-to-server notification from the stand-in for Apple, as the body
 * Apple posts: {"payload": "<JWT>"}, signed as its ID tokens are, issued
 * on the chosen clock, with the event in "events", a JSON string.
 */
export async function appleNotification(type: string, notification: AppleNotification): Promise<{ payload: string }> {
  const now = Date.now() + (notification.clock ?? 0) * 1000
  const forger = notification.forged
    ? (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])).privateKey
    : undefined

  const payload = await sign({
    iss: appleIssuer(),
    aud: notification.audience ?? APPLE_CLIENT_ID,
    iat: Math.floor(now / 1000),
    jti: crypto.randomUUID(),
    events: JSON.stringify({ type, sub: notification.subject, event_time: notification.eventTime ?? now }),
  }, notification.kid, forger)

  return { payload }
}
