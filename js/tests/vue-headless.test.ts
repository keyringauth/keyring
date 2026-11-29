import { afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { createRenderer, createSSRApp, h, reactive, ref, toRaw } from 'vue'
import { renderToString } from 'vue/server-renderer'
import type { Destination } from '../src/headless'
import { useChallenge, useForm, usePasskeyLogin } from '../src/vue-headless'
import { challengeProps, tick } from './hooks'
import { fakeServer, page } from './server'

// The headless hooks against the stand-in Laravel in server.ts, mounted
// with a renderer that draws nothing, as in vue.test.ts.
let server: ReturnType<typeof fakeServer>
let mounted: Array<() => void> = []

beforeEach(() => {
  server = fakeServer()
})

afterEach(() => {
  try {
    mounted.forEach(unmount => unmount())
  } finally {
    mounted = []
    server.restore()
  }
})

const { createApp } = createRenderer<object, object>({
  createElement: () => ({}),
  createText: () => ({}),
  createComment: () => ({}),
  insert: () => {},
  remove: () => {},
  setText: () => {},
  setElementText: () => {},
  parentNode: () => null,
  nextSibling: () => null,
  patchProp: () => {},
})

function mount<T>(use: () => T) {
  let result!: T
  const app = createApp({
    setup() {
      result = use()

      return () => null
    },
  })

  app.mount({})

  let unmounted = false
  const unmount = () => {
    if (!unmounted) {
      unmounted = true
      app.unmount()
    }
  }

  mounted.push(unmount)

  return { result, unmount }
}

describe('vue headless useForm', () => {
  test('puts the fields on the form, and resets them to how they started', () => {
    const { result: form } = mount(() => useForm({ email: '', remember: false, tags: [] as string[] }))

    form.email = 'taylor@example.com'
    form.remember = true
    form.tags.push('work')
    expect(form.data()).toEqual({ email: 'taylor@example.com', remember: true, tags: ['work'] })

    form.reset('email')
    expect(form.data()).toEqual({ email: '', remember: true, tags: ['work'] })

    form.reset()
    expect(form.data()).toEqual({ email: '', remember: false, tags: [] })
  })

  test('starts from reactive fields without sharing them', () => {
    const tags = ref(['work'])
    const cache = new WeakMap()
    const file = new File(['x'], 'avatar.png')
    const blob = new Blob(['x'])
    const initial = reactive({ email: 'taylor@example.com', tags, when: new Date(0), file, blob, cache, shape: Object.create(null) as Record<string, number>, nested: { list: [{ a: 1 }] } })
    const { result: form } = mount(() => useForm(initial))

    form.tags.push('home')
    form.nested.list[0].a = 2
    expect(initial.tags).toEqual(['work'])
    expect(initial.nested.list[0].a).toBe(1)
    expect(form.when).toEqual(new Date(0))
    // Kept by identity, not cloned.
    expect(toRaw(form.file)).toBe(file)
    expect(toRaw(form.blob)).toBe(blob)
    // structuredClone() can't copy it, so it's kept as it is.
    expect(toRaw(form.cache)).toBe(cache)

    form.reset()
    expect(form.tags).toEqual(['work'])
    expect(form.nested.list[0].a).toBe(1)
  })

  test('copies fields that refer to themselves', () => {
    const node: Record<string, any> = { name: 'root', children: [] }
    node.children.push(node)
    node.self = node
    const { result: form } = mount(() => useForm({ node }))

    const copied = toRaw(form.node)
    expect(copied).not.toBe(node)
    expect(toRaw(copied.self)).toBe(copied)
    expect(toRaw(copied.children[0])).toBe(copied)
  })

  test('refuses a field named after any of its own properties', () => {
    const names = ['errors', 'hasErrors', 'error', 'processing', 'data', 'setError', 'clearErrors', 'reset', 'submit', 'get', 'post', 'put', 'patch', 'delete']

    for (const name of names) {
      expect(() => useForm({ [name]: 'x' })).toThrow(`A form field can't be named [${name}]`)
    }

    expect(names).toHaveLength(14)
  })

  test('says which fields clash', () => {
    expect(() => useForm({ error: 'x' })).toThrow("A form field can't be named [error]: the form uses that name itself.")
    expect(() => useForm({ errors: [], processing: false })).toThrow("can't be named [errors, processing]: the form uses those names itself.")
  })

  test('sets and clears errors', () => {
    const { result: form } = mount(() => useForm({ email: '' }))

    form.setError('email', 'Required.')
    form.setError({ password: 'Too short.' })
    expect(form.errors).toEqual({ email: 'Required.', password: 'Too short.' })
    expect(form.hasErrors).toBe(true)

    form.clearErrors('email')
    expect(form.errors).toEqual({ password: 'Too short.' })

    form.error = 'Something went wrong.'
    form.clearErrors()
    expect(form.hasErrors).toBe(false)
    expect(form.error).toBeNull()
  })

  test('posts the fields, keeps a 422 on its fields, and goes where a 202 says', async () => {
    const went: Destination[] = []
    server.reply('POST /login',
      [422, { message: 'Wrong.', errors: { email: ['These credentials do not match.'] } }],
      [202, { status: 'challenge', page: 'challenge', redirect: '/login/challenge' }],
    )
    const { result: form } = mount(() => useForm({ email: '', password: '' }, { navigate: to => went.push(to) }))

    form.email = 'taylor@example.com'
    const posting = form.post('/login')
    expect(form.processing).toBe(true)
    await posting

    expect(server.calls[0].body).toEqual({ email: 'taylor@example.com', password: '' })
    expect(form.errors).toEqual({ email: 'These credentials do not match.' })
    expect(form.processing).toBe(false)

    await form.post('/login')

    expect(form.errors).toEqual({})
    expect(went.map(to => to.page)).toEqual(['challenge'])
  })

  test('sends every method', async () => {
    for (const method of ['GET', 'PUT', 'PATCH', 'DELETE']) {
      server.reply(`${method} /user/thing`, [204])
    }

    const { result: form } = mount(() => useForm({}))

    await form.get('/user/thing')
    await form.put('/user/thing')
    await form.patch('/user/thing')
    await form.delete('/user/thing')

    expect(server.sent()).toEqual(['GET /user/thing', 'PUT /user/thing', 'PATCH /user/thing', 'DELETE /user/thing'])
  })

  test("sends a get's fields in the query string", async () => {
    server.reply('GET /users?name=taylor', [200, { users: [] }])
    const { result: form } = mount(() => useForm({ name: 'taylor' }))

    expect((await form.get('/users')).ok).toBe(true)
  })

  test('shows a failure with no field errors as its error, until the next submit', async () => {
    server.reply('POST /login',
      [419, { message: 'CSRF token mismatch.' }],
      () => Promise.reject(new TypeError('Failed to fetch')),
      [422, { message: 'Wrong.', errors: { email: ['Wrong.'] } }],
    )
    const { result: form } = mount(() => useForm({ email: '' }))

    await form.post('/login')
    expect(form.error).toBe('CSRF token mismatch.')

    await form.post('/login')
    expect(form.error).toBe('Failed to fetch')
    expect(form.processing).toBe(false)

    await form.post('/login')
    expect(form.error).toBeNull()
    expect(form.errors).toEqual({ email: 'Wrong.' })
  })
})

describe('vue headless useChallenge', () => {
  const props = challengeProps({ purpose: 'login', factor: 'totp', authenticator: { factor: 'totp', id: 'a1', name: 'Phone' } })

  test('loads the props once mounted, and picks their component', async () => {
    const Code = { name: 'Code' }
    const slow = server.later()
    server.reply('GET /login/challenge', slow.reply)

    const { result: challenge } = mount(() => useChallenge('login', { totp: Code }))

    expect(challenge.props).toBeNull()
    expect(challenge.loading).toBe(true)
    expect(challenge.component).toBeUndefined()

    slow.send(page('challenge', props))
    await tick()

    expect(challenge.props).toEqual(props)
    expect(challenge.loading).toBe(false)
    expect(challenge.error).toBeNull()
    expect(challenge.component).toBe(Code)
  })

  test('posts the code and the authenticator, clears it, and navigates', async () => {
    const went: Destination[] = []
    server.reply('POST /login/challenge/totp', [200, { status: 'authenticated', redirect: '/dashboard' }])
    const { result: challenge } = mount(() => useChallenge('login', {}, { props, navigate: to => went.push(to) }))

    challenge.form.code = '123456'
    await challenge.submit({ remember: true })

    expect(server.calls[0].body).toEqual({ code: '123456', password: '', trust: false, remember: true, authenticator: 'a1' })
    expect(challenge.form.code).toBe('')
    expect(went.map(to => to.status)).toEqual(['authenticated'])
  })

  test('verifies a key, switches, sends and reloads', async () => {
    const key = challengeProps()
    server.reply('POST /confirm/security-key', [422, { message: 'Bad key.', errors: { credential: ['Bad key.'] } }])
    server.reply('GET /confirm/recovery?authenticator=r1', page('confirm', challengeProps({ factor: 'recovery', authenticator: { factor: 'recovery', id: 'r1', name: 'Recovery codes' } })))
    server.reply('POST /confirm/recovery/send', [500, { message: 'Server Error' }])
    const { result: challenge } = mount(() => useChallenge('confirm', {}, { props: key }))

    const verifying = challenge.verifyKey()
    server.browser.prompts[0].resolve({ id: 'key' })
    await verifying
    expect(challenge.form.errors).toEqual({ credential: 'Bad key.' })

    await challenge.switchTo(key.alternatives[0])
    expect(challenge.props?.factor).toBe('recovery')
    expect(challenge.form.errors).toEqual({})

    await challenge.send()
    expect(challenge.error).toBe('Server Error')

    await challenge.reload()
    expect(server.sent().at(-1)).toBe('GET /confirm/recovery?authenticator=r1')
  })

  test('drops a load still on its way when unmounted', async () => {
    const slow = server.later()
    server.reply('GET /login/challenge', slow.reply)
    const { result: challenge, unmount } = mount(() => useChallenge('login', {}))

    unmount()
    slow.send(page('challenge', props))
    await tick()

    expect(challenge.props).toBeNull()
  })
})

describe('vue headless usePasskeyLogin', () => {
  test('offers autofill once mounted, and navigates after a passkey', async () => {
    const went: Destination[] = []
    server.reply('POST /login/passkey', [200, { status: 'authenticated', redirect: '/dashboard' }])
    const { result: login, unmount } = mount(() => usePasskeyLogin({ autofill: true, remember: () => true, navigate: to => went.push(to) }))

    expect(login.supported.value).toBe(true)
    await tick()
    expect(server.browser.prompts.map(prompt => prompt.autofill)).toEqual([true])

    server.browser.prompts[0].resolve({ id: 'passkey' })
    await tick()
    await tick()

    expect(server.calls.at(-1)?.body).toEqual({ credential: { id: 'passkey' }, remember: true })
    expect(went.map(to => to.status)).toEqual(['authenticated'])
    expect(login.processing.value).toBe(false)

    unmount()
  })

  test('keeps a refused passkey in error', async () => {
    server.reply('POST /login/passkey', [422, { message: 'Refused.', errors: { credential: ['That passkey is not recognised.'] } }])
    const { result: login } = mount(() => usePasskeyLogin())

    login.signIn()
    await tick()
    expect(login.processing.value).toBe(true)

    server.browser.prompts[0].resolve({ id: 'passkey' })
    await tick()
    await tick()

    expect(login.error.value).toBe('That passkey is not recognised.')
    expect(login.processing.value).toBe(false)
  })
})

describe('vue headless hooks on the server', () => {
  test('render without a window, loading nothing, and say the challenge is loading', async () => {
    // As on a server: none of the browser's globals.
    server.restore()
    expect(typeof window).toBe('undefined')

    const seen: Record<string, unknown> = {}
    const props = challengeProps({ purpose: 'login' })
    const app = createSSRApp({
      setup() {
        const challenge = useChallenge('login', {})
        const given = useChallenge('login', {}, { props })
        const form = useForm({ email: '' })
        const passkey = usePasskeyLogin({ autofill: true })

        Object.assign(seen, { props: challenge.props, loading: challenge.loading, givenLoading: given.loading, processing: form.processing, supported: passkey.supported.value })

        return () => h('p', challenge.loading ? 'Loading' : 'Ready')
      },
    })

    expect(await renderToString(app)).toBe('<p>Loading</p>')
    expect(seen).toEqual({ props: null, loading: true, givenLoading: false, processing: false, supported: false })
    expect(server.calls).toEqual([])
  })
})
