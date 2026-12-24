import { afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { KeyringRequestError, type RefusalReason } from '../src/http'
import {
  challengeFlow,
  destination,
  fieldErrors,
  loadChallenge,
  loadPage,
  passkeyLogin,
  request,
  sendCode,
  signInWith,
  submitForm,
  switchTo,
  type ChallengeForm,
  type ChallengeState,
  type Destination,
} from '../src/headless'
import { cancelled, challengeProps, tick } from './hooks'
import { fakeServer, page } from './server'

let server: ReturnType<typeof fakeServer>

beforeEach(() => {
  server = fakeServer()
})

afterEach(() => {
  server.restore()
})

describe('the headless entry points', () => {
  test('never import inertia, however deep', () => {
    const seen = new Set<string>()
    const visit = (file: string) => {
      if (seen.has(file)) {
        return
      }

      seen.add(file)

      // Static and dynamic imports, and re-exports, in either quotes.
      for (const [, from] of readFileSync(file, 'utf8').matchAll(/(?:\bfrom|\bimport)\s*\(?\s*['"]([^'"]+)['"]/g)) {
        expect(from).not.toStartWith('@inertiajs/')

        if (from.startsWith('.')) {
          visit(join(dirname(file), from.replace(/\.js$/, '.ts')))
        }
      }
    }

    for (const entry of ['headless', 'react-headless', 'vue-headless']) {
      visit(join(import.meta.dir, '../src', `${entry}.ts`))
    }

    expect(seen.size).toBeGreaterThan(5)
  })

  test('the import check sees every way of importing', () => {
    const imports = (code: string) => [...code.matchAll(/(?:\bfrom|\bimport)\s*\(?\s*['"]([^'"]+)['"]/g)].map(([, from]) => from)

    expect(imports(`import { a } from "@inertiajs/core"\nconst b = await import('@inertiajs/vue3')\nimport '@inertiajs/react'\nexport * from './x.js'`))
      .toEqual(['@inertiajs/core', '@inertiajs/vue3', '@inertiajs/react', './x.js'])
  })
})

describe('destination', () => {
  test('reads the page, the redirect and the status of an answer or an error', () => {
    const answer = { status: 'challenge', page: 'challenge', redirect: 'https://api.example.com/login/challenge' }

    expect(destination(answer)).toEqual({ ...answer, httpStatus: null, answer })
    expect(destination(new KeyringRequestError(423, 'Confirm.', {}, { page: 'confirm', redirect: '/confirm' }))).toEqual({
      page: 'confirm',
      redirect: '/confirm',
      status: null,
      httpStatus: 423,
      answer: { page: 'confirm', redirect: '/confirm' },
    })
    expect(destination({ redirect: '/dashboard' })?.page).toBeNull()
  })

  test("sends Laravel's own 401 for a guest to the login page", () => {
    const unauthenticated = new KeyringRequestError(401, 'Unauthenticated.', {}, { message: 'Unauthenticated.' })

    expect(destination(unauthenticated)).toEqual({ page: 'login', redirect: null, status: null, httpStatus: 401, answer: { message: 'Unauthenticated.' } })
    expect(destination(new KeyringRequestError(401, 'Signed out.', {}, { status: 'signed-out', page: 'login', redirect: '/login' }))?.redirect).toBe('/login')
    expect(destination(new KeyringRequestError(401, 'Elsewhere.', {}, { redirect: '/sso' }))?.page).toBeNull()
    expect(destination({ message: 'Unauthenticated.' })).toBeNull()
  })

  test("leaves any other 401 alone, such as the app's own or another site's", () => {
    expect(destination(new KeyringRequestError(401, 'Token expired.', {}, { message: 'Token expired.', code: 'token_expired' }))).toBeNull()
    expect(destination(new KeyringRequestError(401, 'Request failed', {}, {}))).toBeNull()
    expect(destination(new KeyringRequestError(401, 'Request failed', {}, { message: 3 }))).toBeNull()
  })

  test('is null when an answer goes nowhere', () => {
    expect(destination({ status: 'code-sent' })).toBeNull()
    expect(destination({ page: 3 })).toBeNull()
    expect(destination(null)).toBeNull()
    expect(destination('nope')).toBeNull()
    expect(destination(new Error('nope'))).toBeNull()
  })
})

describe('request', () => {
  test('keeps the first message of each field', () => {
    expect(fieldErrors({ email: ['First.', 'Second.'], code: 'Only.' })).toEqual({ email: 'First.', code: 'Only.' })
    expect(fieldErrors(undefined)).toEqual({})
  })

  test('says why Keyring refused, and nothing for an answer that worked', async () => {
    server.reply('POST /login', [429, { message: 'Too many login attempts. Please try again in 60 seconds.', errors: { email: ['Too many login attempts. Please try again in 60 seconds.'] }, reason: 'throttled' }])

    const refused = await request('POST', '/login', { email: 'taylor@example.com' })

    expect(refused).toMatchObject({ ok: false, reason: 'throttled' })
    expect(refused.error?.reason).toBe('throttled')

    server.reply('POST /login', [200, { status: 'authenticated', redirect: '/dashboard', alerts: [] }])

    expect((await request('POST', '/login', { email: 'taylor@example.com' })).reason).toBeNull()
  })

  test('passes on a reason a newer server sends that this package doesn\'t list', async () => {
    server.reply('POST /login', [422, { message: 'Not now.', errors: { email: ['Not now.'] }, reason: 'paused' }])

    const refused = await request('POST', '/login', { email: 'taylor@example.com' })
    const reason: RefusalReason | null = refused.reason

    expect(reason).toBe('paused')
  })

  test('resolves to an answer for errors too, and throws when nothing answered', async () => {
    server.reply('POST /login', [422, { message: 'These credentials do not match.', errors: { email: ['These credentials do not match.'] } }])

    const answer = await request('POST', '/login', { email: 'taylor@example.com' })

    expect(answer).toMatchObject({ ok: false, errors: { email: 'These credentials do not match.' }, message: 'These credentials do not match.', reason: null, to: null })
    expect(answer.error?.status).toBe(422)

    server.reply('GET /broken', () => Promise.reject(new TypeError('Failed to fetch')))
    await expect(request('GET', '/broken')).rejects.toThrow('Failed to fetch')
  })

  test("puts a GET's body in the query string, as Inertia does", async () => {
    server.reply('GET /search?q=taylor&page=2&tags[]=a&tags[]=b&filter[name]=c&filter[none]=&on=true'.replace(/\[/g, '%5B').replace(/\]/g, '%5D'), [200, { found: 1 }])
    server.reply('GET /search?sort=name&q=x#top', [200, { found: 2 }])
    server.reply('GET /search', [200, { found: 3 }])

    const answer = await request('GET', '/search', { q: 'taylor', page: 2, tags: ['a', 'b'], filter: { name: 'c', none: null }, on: true, skipped: undefined })

    expect(answer.data).toEqual({ found: 1 })
    expect(server.calls[0].body).toBeUndefined()
    expect((await request('GET', '/search?sort=name#top', { q: 'x' })).data).toEqual({ found: 2 })
    expect((await request('GET', '/search', {})).data).toEqual({ found: 3 })
    expect((await request('GET', '/search', 'not fields')).data).toEqual({ found: 3 })
  })

  test('refuses a GET with a body, as a real fetch does', async () => {
    await expect(fetch('/search', { method: 'GET', body: '{}' })).rejects.toThrow('cannot have body')
  })
})

describe('submitForm', () => {
  const form = () => {
    const changes: Array<[string, unknown]> = []

    return {
      changes,
      setErrors: (errors: Record<string, string>) => changes.push(['errors', errors]),
      setProcessing: (processing: boolean) => changes.push(['processing', processing]),
    }
  }

  test('follows a 202 challenge with navigate', async () => {
    const answer = { status: 'challenge', page: 'challenge', redirect: '/login/challenge' }
    const went: Destination[] = []
    const calls: string[] = []
    server.reply('POST /login', [202, answer])
    const state = form()

    await submitForm('POST', '/login', { email: 'taylor@example.com', password: 'secret' }, {
      navigate: to => went.push(to),
      onSuccess: () => calls.push('success'),
      onFinish: () => calls.push('finish'),
    }, state)

    expect(server.calls[0].body).toEqual({ email: 'taylor@example.com', password: 'secret' })
    expect(went).toEqual([{ ...answer, httpStatus: null, answer }])
    expect(calls).toEqual(['success', 'finish'])
    expect(state.changes).toEqual([['processing', true], ['errors', {}], ['processing', false]])
  })

  test('keeps the errors of a 422, and sends what transform gives', async () => {
    server.reply('PUT /user/password', [422, { message: 'Too short.', errors: { password: ['Too short.'] } }])
    const state = form()
    let errors = {}

    const answer = await submitForm('PUT', '/user/password', { password: 'a' }, {
      transform: data => ({ ...data, password_confirmation: 'a' }),
      onError: given => (errors = given),
    }, state)

    expect(server.calls[0].body).toEqual({ password: 'a', password_confirmation: 'a' })
    expect(answer.ok).toBe(false)
    expect(errors).toEqual({ password: 'Too short.' })
    expect(state.changes).toContainEqual(['errors', { password: 'Too short.' }])
  })

  test('goes to the confirm page on a 423, and stays put without navigate', async () => {
    const went: Destination[] = []
    server.reply('DELETE /user/sessions', [423, { message: 'Please confirm.', page: 'confirm', redirect: '/confirm' }])

    await submitForm('DELETE', '/user/sessions', {}, { navigate: to => went.push(to) }, form())
    const answer = await submitForm('DELETE', '/user/sessions', {}, {}, form())

    expect(went.map(to => to.page)).toEqual(['confirm'])
    expect(answer.to?.page).toBe('confirm')
  })

  test('sends the fields of a GET in the query string', async () => {
    server.reply('GET /users?name=taylor', [200, { users: [] }])

    const answer = await submitForm('GET', '/users', { name: 'taylor' }, {}, form())

    expect(answer.ok).toBe(true)
    expect(server.sent()).toEqual(['GET /users?name=taylor'])
  })

  test('resolves when nothing answered, with the reason as the form error', async () => {
    server.reply('POST /login', () => Promise.reject(new TypeError('Failed to fetch')))
    const state = form()
    const errors: Array<string | null> = []
    let finished = false
    let failed: unknown = null

    const answer = await submitForm('POST', '/login', {}, { onError: (_, given) => (failed = given), onFinish: () => (finished = true) }, { ...state, setFormError: message => errors.push(message) })

    expect(answer).toEqual({ ok: false, data: {}, errors: {}, message: 'Failed to fetch', reason: null, error: null, to: null })
    expect(failed).toBe(answer)
    expect(errors).toEqual([null, 'Failed to fetch'])
    expect(state.changes.at(-1)).toEqual(['processing', false])
    expect(finished).toBe(true)
  })

  test('rejects for a body JSON cannot hold, or a fetch that throws anything but a TypeError', async () => {
    const cyclic: Record<string, unknown> = {}
    cyclic.self = cyclic
    const state = form()

    await expect(submitForm('POST', '/thing', cyclic, {}, state)).rejects.toThrow(TypeError)
    await expect(submitForm('POST', '/thing', { big: 1n }, {}, state)).rejects.toThrow(TypeError)
    expect(server.calls).toEqual([])
    expect(state.changes.at(-1)).toEqual(['processing', false])

    server.reply('POST /thing', () => Promise.reject(new RangeError('A bug in a custom fetch.')))
    await expect(submitForm('POST', '/thing', {}, {}, state)).rejects.toThrow('A bug in a custom fetch.')
  })

  test('takes a request aborted or timed out for one that got no answer', async () => {
    server.reply('POST /thing',
      () => Promise.reject(new DOMException('The operation timed out.', 'TimeoutError')),
      () => Promise.reject(new DOMException('The operation was aborted.', 'AbortError')),
      () => Promise.reject(new DOMException('Nope.', 'SecurityError')),
    )
    const errors: Array<string | null> = []
    const state = { ...form(), setFormError: (message: string | null) => errors.push(message) }

    expect((await submitForm('POST', '/thing', {}, {}, state)).message).toBe('The operation timed out.')
    expect((await submitForm('POST', '/thing', {}, {}, state)).message).toBe('The operation was aborted.')
    await expect(submitForm('POST', '/thing', {}, {}, state)).rejects.toThrow('Nope.')
    expect(errors).toEqual([null, 'The operation timed out.', null, 'The operation was aborted.', null])
  })

  test('leaves the form error alone when told to', async () => {
    server.reply('POST /thing', [419, { message: 'CSRF token mismatch.' }])
    const errors: Array<string | null> = []

    await submitForm('POST', '/thing', {}, { formError: false }, { ...form(), setFormError: message => errors.push(message) })

    expect(errors).toEqual([])
  })

  test('gives the form an error only for a failure with no field errors and nowhere to go', async () => {
    server.reply('POST /thing',
      [419, { message: 'CSRF token mismatch.' }],
      [422, { message: 'Invalid.', errors: { name: ['Invalid.'] } }],
      [423, { message: 'Please confirm.', page: 'confirm', redirect: '/confirm' }],
    )
    const errors: Array<string | null> = []
    const state = { ...form(), setFormError: (message: string | null) => errors.push(message) }

    await submitForm('POST', '/thing', {}, {}, state)
    await submitForm('POST', '/thing', {}, {}, state)
    await submitForm('POST', '/thing', {}, { navigate: () => {} }, state)
    // Nothing follows a 423 without navigate, so it shows.
    await submitForm('POST', '/thing', {}, {}, state)

    expect(errors).toEqual([null, 'CSRF token mismatch.', null, null, null, 'Please confirm.'])
  })
})

describe('pages', () => {
  test('load as JSON, the challenge for one authenticator', async () => {
    server.reply('GET /devices/d1/report?expires=1&signature=abc', page('device-report', { device: 'Firefox on Linux' }))
    server.reply('GET /confirm/recovery?authenticator=r%2F1', page('confirm', challengeProps({ factor: 'recovery' })))
    server.reply('GET /login/challenge', page('challenge', challengeProps({ purpose: 'login' })))

    expect(await loadPage('/devices/d1/report?expires=1&signature=abc')).toEqual({ page: 'device-report', props: { device: 'Firefox on Linux' } })
    expect((await switchTo(challengeProps(), { factor: 'recovery', id: 'r/1', name: 'Recovery codes' })).factor).toBe('recovery')
    expect((await loadChallenge('login')).purpose).toBe('login')
  })

  test('throw an answer without props, for destination() to read', async () => {
    server.reply('GET /login/challenge',
      [200, { status: 'authenticated', redirect: '/dashboard' }],
      [200, { message: 'Nothing here.', props: null }],
      [204],
    )

    const error = await loadChallenge('login').catch(error => error)

    expect(error).toBeInstanceOf(KeyringRequestError)
    expect(destination(error)?.redirect).toBe('/dashboard')
    // It worked: the 200 is no failure's status.
    expect(destination(error)?.httpStatus).toBeNull()
    await expect(loadChallenge('login')).rejects.toThrow('Nothing here.')
    await expect(loadChallenge('login')).rejects.toThrow('The answer had no page to show.')
  })

  test('send a code for the authenticator shown', async () => {
    server.reply('POST /login/challenge/email-code/send', [200, { status: 'code-sent' }])

    const answer = await sendCode(challengeProps({ purpose: 'login', factor: 'email-code', authenticator: { factor: 'email-code', id: 'e1', name: 'Email' } }))

    expect(answer.ok).toBe(true)
    expect(server.calls[0].body).toEqual({ authenticator: 'e1' })
  })
})

describe('passkey sign in', () => {
  const callbacks = () => {
    const seen: Array<string | null> = []

    return { seen, onError: (message: string | null) => seen.push(message), onFinish: () => seen.push('finish') }
  }

  test('goes where the answer says, then finishes', async () => {
    const went: Destination[] = []
    const given = callbacks()
    server.reply('POST /login/passkey', [200, { status: 'authenticated', redirect: 'https://app.example.com/dashboard' }])

    await signInWith('passkey', { id: 'passkey' }, true, { ...given, navigate: to => went.push(to) })

    expect(server.calls[0].body).toEqual({ credential: { id: 'passkey' }, remember: true })
    expect(went.map(to => to.status)).toEqual(['authenticated'])
    expect(given.seen).toEqual(['finish'])
  })

  test('reports the first error, the message without one, and a request that failed', async () => {
    const given = callbacks()
    server.reply('POST /login/passkey',
      [422, { message: 'Not recognised.', errors: { credential: ['That passkey is not recognised.'] } }],
      [429, { message: 'Too many attempts.' }],
      () => Promise.reject(new TypeError('Failed to fetch')),
    )

    await signInWith('passkey', {}, false, given)
    await signInWith('passkey', {}, false, given)
    await signInWith('passkey', {}, false, given)

    expect(given.seen).toEqual(['That passkey is not recognised.', 'finish', 'Too many attempts.', 'finish', 'Failed to fetch', 'finish'])
  })

  test('says not to retry after a refused csrf token or a 429, in either form a backend sends it', async () => {
    const retries: Array<boolean | undefined> = []
    server.reply('POST /login/passkey',
      [419, { message: 'CSRF token mismatch.' }],
      [403, { message: 'CSRF token mismatch.' }, { 'X-CSRF-Error': 'token-mismatch' }],
      [429, { message: 'Too many attempts.' }],
      [403, { message: 'Forbidden.' }],
      [422, { message: 'Not recognised.' }],
    )

    for (let i = 0; i < 5; i++) {
      await signInWith('passkey', {}, false, { onError: (_message, retry) => retries.push(retry), onFinish: () => {} })
    }

    expect(retries).toEqual([false, false, false, true, true])
  })

  test('passkeyLogin posts with json and navigates', async () => {
    const went: Destination[] = []
    const states: Array<{ processing: boolean, error: string | null }> = []
    server.reply('POST /login/passkey', [202, { status: 'challenge', page: 'challenge', redirect: '/login/challenge' }])
    const login = passkeyLogin({ navigate: to => went.push(to) }, state => states.push(state))

    login.signIn()
    await tick()
    server.browser.prompts[0].resolve({ id: 'passkey' })
    await tick()
    await tick()

    expect(went.map(to => to.page)).toEqual(['challenge'])
    expect(states.at(-1)).toEqual({ processing: false, error: null })
    login.stop()
  })

  test('passkeyLogin offers autofill again after a refusal', async () => {
    const states: Array<{ processing: boolean, error: string | null }> = []
    server.reply('POST /login/passkey', [422, { message: 'Refused.', errors: { credential: ['Refused.'] } }])
    const login = passkeyLogin({ autofill: true }, state => states.push(state))
    await login.start()
    await tick()

    server.browser.prompts[0].resolve({ id: 'passkey' })
    await tick()
    await tick()

    expect(states.at(-1)).toEqual({ processing: false, error: 'Refused.' })
    expect(server.browser.prompts.map(prompt => prompt.autofill)).toEqual([true, true])
    login.stop()
  })
})

describe('challengeFlow', () => {
  // A form that only records what the flow asks of it, and submits with
  // submitForm as the hooks' forms do.
  function flow(purpose: 'login' | 'confirm', options: Parameters<typeof challengeFlow>[1] = {}) {
    const went: Destination[] = []
    const states: ChallengeState[] = []
    const fields = { code: '123456', password: '', trust: false }
    const record = {
      errors: {} as Record<string, string>,
      resets: [] as string[][],
      processing: false,
    }
    const form: ChallengeForm = {
      submit: (method, url, given = {}) => submitForm(method, url, fields, given, {
        setErrors: errors => (record.errors = errors),
        setProcessing: processing => (record.processing = processing),
      }),
      setError: (field, message) => (record.errors = { ...record.errors, [field]: message }),
      clearErrors: () => (record.errors = {}),
      reset: (...given) => record.resets.push(given),
    }
    const challenge = challengeFlow(purpose, { navigate: to => went.push(to), ...options }, () => form, state => states.push(state))

    return { challenge, went, states, record, state: () => states.at(-1)! }
  }

  const loginProps = challengeProps({ purpose: 'login', factor: 'totp', authenticator: { factor: 'totp', id: 'a1', name: 'Phone' } })

  test('loads the props once started, and does nothing before', async () => {
    server.reply('GET /login/challenge', page('challenge', loginProps))
    const { challenge, state, states } = flow('login')

    await challenge.submit()
    await challenge.verifyKey()
    await challenge.send()
    expect(server.calls).toHaveLength(0)

    const started = challenge.start()
    expect(states.at(-1)).toEqual({ props: null, loading: true, error: null })
    await started

    expect(state()).toEqual({ props: loginProps, loading: false, error: null })
  })

  test('starts with the props it was given', async () => {
    const { challenge } = flow('login', { props: loginProps })

    await challenge.start()

    expect(server.calls).toHaveLength(0)
  })

  test('posts the fields and the authenticator, then clears the secrets and goes on', async () => {
    server.reply('POST /login/challenge/totp', [200, { status: 'authenticated', redirect: 'https://app.example.com/dashboard' }])
    const { challenge, went, record } = flow('login', { props: loginProps })

    await challenge.submit({ remember: true })

    expect(server.calls[0].body).toEqual({ code: '123456', password: '', trust: false, remember: true, authenticator: 'a1' })
    expect(went.map(to => to.status)).toEqual(['authenticated'])
    expect(record.resets).toEqual([['code', 'password']])
  })

  test('loads the page again for another factor, instead of navigating', async () => {
    const next = challengeProps({ purpose: 'login', factor: 'password' })
    server.reply('POST /login/challenge/totp', [202, { status: 'challenge', page: 'challenge', redirect: '/login/challenge' }])
    server.reply('GET /login/challenge', page('challenge', next))
    const { challenge, went, state } = flow('login', { props: loginProps })

    await challenge.submit()

    expect(went).toEqual([])
    expect(state().props).toEqual(next)
  })

  test('keeps a wrong code on the field', async () => {
    server.reply('POST /login/challenge/totp', [422, { message: 'Invalid.', errors: { code: ['Invalid.'] } }])
    const { challenge, record, state } = flow('login', { props: loginProps })

    await challenge.submit()

    expect(record.errors).toEqual({ code: 'Invalid.' })
    expect(state().error).toBeNull()
  })

  test('sends a sign in that ran out to the login page, with the reason', async () => {
    server.reply('POST /login/challenge/totp', [422, { message: 'Expired.', errors: { email: ['Expired.'] }, page: 'login', redirect: '/login' }])
    const { challenge, went } = flow('login', { props: loginProps })

    await challenge.submit()

    expect(went.map(to => [to.page, to.answer.errors])).toEqual([['login', { email: ['Expired.'] }]])
  })

  test('starts a confirm that ran out again on this page, with the reason', async () => {
    const next = challengeProps({ factor: 'password' })
    server.reply('POST /confirm/security-key', [422, { message: 'Expired.', errors: { password: ['Expired.'] }, page: 'confirm', redirect: '/confirm' }])
    server.reply('GET /confirm', page('confirm', next))
    const { challenge, went, record, state } = flow('confirm', { props: challengeProps() })

    await challenge.submit()

    expect(went).toEqual([])
    expect(state().props).toEqual(next)
    expect(record.errors).toEqual({ password: 'Expired.' })
  })

  test('shows an answer that is neither a field error nor a page as error', async () => {
    server.reply('POST /login/challenge/totp', [419, { message: 'CSRF token mismatch.' }], () => Promise.reject(new TypeError('Failed to fetch')))
    const { challenge, state } = flow('login', { props: loginProps })

    await challenge.submit()
    expect(state().error).toBe('CSRF token mismatch.')

    await challenge.submit()
    expect(state().error).toBe('Failed to fetch')
  })

  test('shows the message of an answer nothing took, without navigate', async () => {
    server.reply('GET /confirm', [401, { message: 'Unauthenticated.' }])
    server.reply('POST /confirm/security-key', [401, { message: 'Unauthenticated.' }])
    const states: ChallengeState[] = []
    const errors: Record<string, string>[] = []
    const form: ChallengeForm = {
      submit: (method, url, given = {}) => submitForm(method, url, {}, given, { setErrors: given => errors.push(given), setProcessing: () => {} }),
      setError: () => {},
      clearErrors: () => {},
      reset: () => {},
    }
    const loading = challengeFlow('confirm', {}, () => form, state => states.push(state))

    await loading.start()
    expect(states.at(-1)).toEqual({ props: null, loading: false, error: 'Unauthenticated.' })

    const submitting = challengeFlow('confirm', { props: challengeProps() }, () => form, state => states.push(state))
    await submitting.submit()
    expect(states.at(-1)?.error).toBe('Unauthenticated.')
  })

  test('shows a sign in that ran out, without navigate, on load and on submit', async () => {
    const expired = [422, { message: 'Your sign in expired.', errors: { email: ['Your sign in expired.'] }, page: 'login', redirect: '/login' }] as [number, unknown]
    server.reply('GET /login/challenge', expired)
    server.reply('POST /login/challenge/totp', expired)
    const states: ChallengeState[] = []
    const form: ChallengeForm = {
      submit: (method, url, given = {}) => submitForm(method, url, {}, given, { setErrors: () => {}, setProcessing: () => {} }),
      setError: () => {},
      clearErrors: () => {},
      reset: () => {},
    }

    await challengeFlow('login', {}, () => form, state => states.push(state)).start()
    expect(states.at(-1)?.error).toBe('Your sign in expired.')

    await challengeFlow('login', { props: loginProps }, () => form, state => states.push(state)).submit()
    expect(states.at(-1)?.error).toBe('Your sign in expired.')
  })

  test('shows a confirm that ran out again, with nothing on a field, once it was loaded once more', async () => {
    server.reply('GET /confirm', [422, { message: 'Too many attempts.', page: 'confirm', redirect: '/confirm' }])
    const { challenge, went, state } = flow('confirm')

    await challenge.start()

    expect(server.sent()).toEqual(['GET /confirm', 'GET /confirm'])
    expect(went).toEqual([])
    expect(state().error).toBe('Too many attempts.')
  })

  test('reads navigate when an answer comes, so it may be swapped', async () => {
    server.reply('POST /login/challenge/totp', [200, { status: 'authenticated', redirect: '/dashboard' }])
    const went: Destination[] = []
    const options: Parameters<typeof challengeFlow>[1] = { props: loginProps }
    const form: ChallengeForm = {
      submit: (method, url, given = {}) => submitForm(method, url, {}, given, { setErrors: () => {}, setProcessing: () => {} }),
      setError: () => {},
      clearErrors: () => {},
      reset: () => {},
    }
    const challenge = challengeFlow('login', options, () => form, () => {})
    options.navigate = to => went.push(to)

    await challenge.submit()

    expect(went.map(to => to.status)).toEqual(['authenticated'])
  })

  test('shows a navigate that threw after a submit', async () => {
    server.reply('POST /login/challenge/totp', [200, { status: 'authenticated', redirect: '/dashboard' }])
    const { challenge, state } = flow('login', { props: loginProps, navigate: () => { throw new Error('No route for home.') } })

    await challenge.submit()

    expect(state().error).toBe('No route for home.')
  })

  test('prompts for the key and submits the credential, and shows a failed prompt', async () => {
    server.reply('POST /confirm/security-key', [200, { status: 'authenticated', redirect: '/settings' }])
    const { challenge, record, went } = flow('confirm', { props: challengeProps() })

    const verifying = challenge.verifyKey()
    server.browser.prompts[0].resolve({ id: 'key' })
    await verifying

    expect(server.calls[0].body).toMatchObject({ credential: { id: 'key' }, authenticator: 'k1' })
    expect(went.map(to => to.status)).toEqual(['authenticated'])

    const closing = challenge.verifyKey()
    server.browser.prompts[1].reject(cancelled())
    await closing
    expect(record.errors).toEqual({})

    const failing = challenge.verifyKey()
    server.browser.prompts[2].reject(new DOMException('This key is not registered.', 'InvalidStateError'))
    await failing
    expect(record.errors).toEqual({ credential: 'This key is not registered.' })

    // Switching factors aborts an open WebAuthn prompt and drops any late credential.
    server.reply('GET /confirm/totp?authenticator=a1', [200, { ...loginProps, purpose: 'confirm' }])
    const pending = challenge.verifyKey()
    const switched = challenge.switchTo({ factor: 'totp', id: 'a1', name: 'App' })
    server.browser.prompts[3].resolve({ id: 'late-key' })
    await Promise.all([pending, switched])

    expect(server.calls.filter(call => call.method === 'POST')).toHaveLength(1)
  })

  test('switches to another authenticator, keeping only the newest', async () => {
    const recovery = challengeProps({ purpose: 'login', factor: 'recovery' })
    const password = challengeProps({ purpose: 'login', factor: 'password' })
    const slow = server.later()
    server.reply('GET /login/challenge/recovery?authenticator=r1', slow.reply)
    server.reply('GET /login/challenge/password', page('challenge', password))
    const { challenge, record, state } = flow('login', { props: loginProps })
    record.errors = { code: 'Invalid.' }

    const first = challenge.switchTo(loginProps.alternatives[0])
    await challenge.switchTo(loginProps.alternatives[1])
    slow.send(page('challenge', recovery))
    await first

    expect(record.errors).toEqual({})
    expect(record.resets).toEqual([['code', 'password'], ['code', 'password']])
    expect(state().props).toEqual(password)
  })

  test('drops what was loading when stopped, a failure too', async () => {
    const slow = server.later()
    server.reply('GET /login/challenge', slow.reply)
    const { challenge, states } = flow('login')

    const started = challenge.start()
    challenge.stop()
    slow.send([422, { message: 'Expired.', errors: { email: ['Expired.'] }, page: 'login', redirect: '/login' }])
    await started

    expect(states).toEqual([{ props: null, loading: true, error: null }])
  })

  test('goes where a failed load says, or shows why', async () => {
    server.reply('GET /login/challenge',
      [422, { message: 'Expired.', errors: { email: ['Expired.'] }, page: 'login', redirect: '/login' }],
      [401, { message: 'Unauthenticated.' }],
      [500, { message: 'Server Error' }],
      () => Promise.reject(new TypeError('Failed to fetch')),
    )
    const { challenge, went, state } = flow('login')

    await challenge.start()
    expect(went.map(to => to.page)).toEqual(['login'])
    expect(state().error).toBeNull()

    // Laravel's own 401, for a guest: to the login page too.
    await challenge.start()
    expect(went.map(to => to.page)).toEqual(['login', 'login'])
    expect(state().error).toBeNull()

    await challenge.start()
    expect(state().error).toBe('Server Error')

    await challenge.start()
    expect(state()).toEqual({ props: null, loading: false, error: 'Failed to fetch' })
  })

  test('shows a navigate that threw while loading, and never rejects', async () => {
    server.reply('GET /login/challenge', [401, { message: 'Unauthenticated.' }])
    const challenge = challengeFlow('login', { navigate: () => Promise.reject(new Error('No route for login.')) }, () => ({} as ChallengeForm), () => {})
    const states: ChallengeState[] = []
    const watched = challengeFlow('login', { navigate: () => { throw new Error('No route for login.') } }, () => ({} as ChallengeForm), state => states.push(state))

    await expect(challenge.start()).resolves.toBeUndefined()
    await watched.start()

    expect(states.at(-1)).toEqual({ props: null, loading: false, error: 'No route for login.' })
  })

  test('loads a confirm that ran out only once more', async () => {
    server.reply('GET /confirm', [422, { message: 'Expired.', errors: { password: ['Expired.'] }, page: 'confirm', redirect: '/confirm' }])
    const { challenge, went, record } = flow('confirm')

    await challenge.start()

    expect(server.sent()).toEqual(['GET /confirm', 'GET /confirm'])
    expect(went).toEqual([])
    expect(record.errors).toEqual({ password: 'Expired.' })
  })

  test('sends a code, then loads the page again to show it was sent', async () => {
    const props = challengeProps({ purpose: 'login', factor: 'email-code', authenticator: { factor: 'email-code', id: 'e1', name: 'Email' }, challenge: { sent: false } })
    server.reply('POST /login/challenge/email-code/send', [200, { status: 'code-sent' }])
    server.reply('GET /login/challenge/email-code?authenticator=e1', page('challenge', { ...props, challenge: { sent: true } }))
    const { challenge, state } = flow('login', { props })

    await challenge.send()

    expect(server.sent()).toEqual(['POST /login/challenge/email-code/send', 'GET /login/challenge/email-code?authenticator=e1'])
    expect(state().props?.challenge).toEqual({ sent: true })

    await challenge.reload()
    expect(server.sent()).toHaveLength(3)
  })

  test('stays on the authenticator the user switched to while a code was sending', async () => {
    const props = challengeProps({ purpose: 'login', factor: 'email-code', authenticator: { factor: 'email-code', id: 'e1', name: 'Email' }, alternatives: [{ factor: 'recovery', id: 'r1', name: 'Recovery codes' }] })
    const recovery = challengeProps({ purpose: 'login', factor: 'recovery', authenticator: { factor: 'recovery', id: 'r1', name: 'Recovery codes' } })
    const sending = server.later()
    const switching = server.later()
    server.reply('POST /login/challenge/email-code/send', sending.reply)
    server.reply('GET /login/challenge/recovery?authenticator=r1', switching.reply)
    server.reply('GET /login/challenge/email-code?authenticator=e1', page('challenge', props))
    const { challenge, state } = flow('login', { props })

    // Switched while the send is out, and it answers first, then after.
    const sent = challenge.send()
    await tick()
    const switched = challenge.switchTo(props.alternatives[0])
    sending.send([200, { status: 'code-sent' }])
    await sent
    switching.send(page('challenge', recovery))
    await switched

    expect(server.sent()).toEqual(['POST /login/challenge/email-code/send', 'GET /login/challenge/recovery?authenticator=r1'])
    expect(state().props).toEqual(recovery)
  })

  test('does not load again after a send once switched', async () => {
    const props = challengeProps({ purpose: 'login', factor: 'email-code', authenticator: { factor: 'email-code', id: 'e1', name: 'Email' }, alternatives: [{ factor: 'recovery', id: 'r1', name: 'Recovery codes' }] })
    const recovery = challengeProps({ purpose: 'login', factor: 'recovery', authenticator: { factor: 'recovery', id: 'r1', name: 'Recovery codes' } })
    const sending = server.later()
    server.reply('POST /login/challenge/email-code/send', sending.reply)
    server.reply('GET /login/challenge/recovery?authenticator=r1', page('challenge', recovery))
    const { challenge, state } = flow('login', { props })

    const sent = challenge.send()
    await challenge.switchTo(props.alternatives[0])
    sending.send([200, { status: 'code-sent' }])
    await sent

    expect(server.sent()).toEqual(['POST /login/challenge/email-code/send', 'GET /login/challenge/recovery?authenticator=r1'])
    expect(state().props).toEqual(recovery)
  })

  test('drops a send that failed once the user switched, but follows one that leaves the page', async () => {
    const props = challengeProps({ purpose: 'login', factor: 'email-code', authenticator: { factor: 'email-code', id: 'e1', name: 'Email' }, alternatives: [{ factor: 'recovery', id: 'r1', name: 'Recovery codes' }] })
    const recovery = challengeProps({ purpose: 'login', factor: 'recovery', authenticator: { factor: 'recovery', id: 'r1', name: 'Recovery codes' } })
    server.reply('GET /login/challenge/recovery?authenticator=r1', page('challenge', recovery))
    const replies = [
      [422, { message: 'Too many attempts.', errors: { code: ['Too many attempts.'] } }],
      [500, { message: 'Server Error' }],
      new TypeError('Failed to fetch'),
      [202, { status: 'challenge', page: 'challenge', redirect: '/login/challenge' }],
      [422, { message: 'Expired.', errors: { email: ['Expired.'] }, page: 'login', redirect: '/login' }],
    ]
    const went: Array<string | null> = []

    for (const reply of replies) {
      const sending = server.later()
      server.reply('POST /login/challenge/email-code/send', reply instanceof TypeError ? () => Promise.reject(reply) : sending.reply)
      const { challenge, record, state, went: wentHere } = flow('login', { props })

      // The send goes out for the email factor, then the user switches.
      const sent = challenge.send()
      await challenge.switchTo(props.alternatives[0])

      if (!(reply instanceof TypeError)) {
        sending.send(reply as [number, unknown])
      }

      await sent

      expect(record.errors).toEqual({})
      expect(state()).toEqual({ props: recovery, loading: false, error: null })
      went.push(...wentHere.map(to => to.page))
    }

    // Only the sign in that ran out was followed: it ran out for every factor.
    expect(went).toEqual(['login'])
    expect(server.sent().filter(sent => sent.startsWith('GET'))).toHaveLength(replies.length)
  })

  test('drops a send that failed after stop(), but follows one that leaves the page', async () => {
    const props = challengeProps({ purpose: 'login', factor: 'email-code', authenticator: { factor: 'email-code', id: 'e1', name: 'Email' } })

    for (const reply of [
      [429, { message: 'Too many attempts.', errors: { code: ['Too many attempts.'] } }],
      [422, { message: 'Expired.', errors: { email: ['Expired.'] }, page: 'login', redirect: '/login' }],
    ] as Array<[number, unknown]>) {
      const sending = server.later()
      server.reply('POST /login/challenge/email-code/send', sending.reply)
      const { challenge, record, went, states } = flow('login', { props })

      const sent = challenge.send()
      challenge.stop()
      const seen = states.length
      sending.send(reply)
      await sent

      expect(record.errors).toEqual({})
      expect(states.slice(seen)).toEqual([])
      expect(went.map(to => to.page)).toEqual(reply[0] === 422 ? ['login'] : [])
    }
  })

  test('shows why a code was not sent', async () => {
    const props = challengeProps({ purpose: 'login', factor: 'email-code', authenticator: { factor: 'email-code', id: 'e1', name: 'Email' } })
    server.reply('POST /login/challenge/email-code/send',
      [429, { message: 'Too many attempts.', errors: { code: ['Too many attempts.'] } }],
      [422, { message: 'Too many codes.', errors: { email: ['Too many codes.'] }, page: 'login', redirect: '/login' }],
      [500, { message: 'Server Error' }],
      () => Promise.reject(new TypeError('Failed to fetch')),
    )
    const { challenge, record, went, state } = flow('login', { props })

    await challenge.send()
    expect(record.errors).toEqual({ code: 'Too many attempts.' })

    await challenge.send()
    expect(went.map(to => to.page)).toEqual(['login'])

    await challenge.send()
    expect(state().error).toBe('Server Error')

    await challenge.send()
    expect(state().error).toBe('Failed to fetch')
  })
})
