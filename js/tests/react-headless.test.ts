import { afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { act, createElement, StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { renderToString } from 'react-dom/server'
import type { Destination } from '../src/headless'
import { useChallenge, useForm, usePasskeyLogin } from '../src/react-headless'
import { challengeProps, tick } from './hooks'
import { fakeServer, page } from './server'

// The headless hooks rendered with react-dom, against the stand-in Laravel
// in server.ts. See react.test.ts for the little of a DOM react-dom needs.
const document = { nodeType: 9, cookie: '', addEventListener() {}, removeEventListener() {} }
const element = () => ({ nodeType: 1, nodeName: 'DIV', tagName: 'DIV', namespaceURI: 'http://www.w3.org/1999/xhtml', ownerDocument: document, addEventListener() {}, removeEventListener() {} })

let server: ReturnType<typeof fakeServer>
let mounted: Array<() => Promise<void>> = []

beforeEach(() => {
  server = fakeServer({ document, HTMLIFrameElement: class {}, IS_REACT_ACT_ENVIRONMENT: true })
})

afterEach(async () => {
  try {
    for (const unmount of mounted) {
      await unmount()
    }
  } finally {
    mounted = []
    server.restore()
  }
})

async function render<P, T>(use: (props: P) => T, props: P, { strict = false } = {}) {
  const result = { current: undefined as T }
  const root = createRoot(element() as any)
  let unmounted = false
  const unmount = async () => {
    if (!unmounted) {
      unmounted = true
      await act(async () => root.unmount())
    }
  }

  mounted.push(unmount)
  const Probe = ({ props }: { props: P }) => {
    result.current = use(props)

    return null
  }
  const tree = (props: P) => strict ? createElement(StrictMode, null, createElement(Probe, { props })) : createElement(Probe, { props })

  await act(async () => root.render(tree(props)))

  return {
    result,
    rerender: (next: P) => act(async () => root.render(tree(next))),
    unmount,
  }
}

describe('react headless useForm', () => {
  test('holds the fields, and resets them to how they started', async () => {
    const { result } = await render(() => useForm({ email: '', remember: false }), undefined)

    await act(async () => result.current.setData('email', 'taylor@example.com'))
    await act(async () => result.current.setData({ remember: true }))
    expect(result.current.data).toEqual({ email: 'taylor@example.com', remember: true })

    await act(async () => result.current.reset('email'))
    expect(result.current.data).toEqual({ email: '', remember: true })

    await act(async () => result.current.reset())
    expect(result.current.data).toEqual({ email: '', remember: false })
  })

  test('sets and clears errors', async () => {
    const { result } = await render(() => useForm({ email: '' }), undefined)

    await act(async () => result.current.setError('email', 'Required.'))
    await act(async () => result.current.setError({ password: 'Too short.' }))
    expect(result.current.errors).toEqual({ email: 'Required.', password: 'Too short.' })
    expect(result.current.hasErrors).toBe(true)

    await act(async () => result.current.clearErrors('email'))
    expect(result.current.errors).toEqual({ password: 'Too short.' })

    await act(async () => result.current.clearErrors())
    expect(result.current.hasErrors).toBe(false)
  })

  test('posts the latest fields, keeps a 422 on its fields, and goes where a 202 says', async () => {
    const went: Destination[] = []
    server.reply('POST /login',
      [422, { message: 'Wrong.', errors: { email: ['These credentials do not match.'] } }],
      [202, { status: 'challenge', page: 'challenge', redirect: '/login/challenge' }],
    )
    const { result } = await render(() => useForm({ email: '', password: '' }, { navigate: to => went.push(to) }), undefined)

    let posting!: Promise<unknown>
    await act(async () => {
      result.current.setData('email', 'taylor@example.com')
      posting = result.current.post('/login')
    })
    await act(async () => {
      await posting
    })

    expect(server.calls[0].body).toEqual({ email: 'taylor@example.com', password: '' })
    expect(result.current.errors).toEqual({ email: 'These credentials do not match.' })
    expect(result.current.processing).toBe(false)

    await act(async () => {
      await result.current.post('/login')
    })

    expect(result.current.errors).toEqual({})
    expect(went.map(to => to.page)).toEqual(['challenge'])
  })

  test('sends every method', async () => {
    for (const method of ['GET', 'PUT', 'PATCH', 'DELETE']) {
      server.reply(`${method} /user/thing`, [204])
    }

    const { result } = await render(() => useForm({}), undefined)

    await act(async () => {
      await result.current.get('/user/thing')
      await result.current.put('/user/thing')
      await result.current.patch('/user/thing')
      await result.current.delete('/user/thing')
    })

    expect(server.sent()).toEqual(['GET /user/thing', 'PUT /user/thing', 'PATCH /user/thing', 'DELETE /user/thing'])
  })

  test("sends a get's fields in the query string", async () => {
    server.reply('GET /users?name=taylor&page=2', [200, { users: [] }])
    const { result } = await render(() => useForm({ name: 'taylor', page: 2 }), undefined)

    let answer!: Awaited<ReturnType<typeof result.current.get>>
    await act(async () => {
      answer = await result.current.get('/users')
    })

    expect(answer.ok).toBe(true)
    expect(result.current.error).toBeNull()
  })

  test('shows a failure with no field errors as its error, until the next submit', async () => {
    server.reply('POST /login',
      [419, { message: 'CSRF token mismatch.' }],
      () => Promise.reject(new TypeError('Failed to fetch')),
      [422, { message: 'Wrong.', errors: { email: ['Wrong.'] } }],
    )
    const { result } = await render(() => useForm({ email: '' }), undefined)

    await act(async () => {
      await result.current.post('/login')
    })
    expect(result.current.error).toBe('CSRF token mismatch.')

    await act(async () => {
      await result.current.post('/login')
    })
    expect(result.current.error).toBe('Failed to fetch')
    expect(result.current.processing).toBe(false)

    await act(async () => {
      await result.current.post('/login')
    })
    expect(result.current.error).toBeNull()
    expect(result.current.errors).toEqual({ email: 'Wrong.' })
  })

  test('sets its error by hand, and clears it with every error', async () => {
    const { result } = await render(() => useForm({ email: '' }), undefined)

    await act(async () => result.current.setFormError('Something went wrong.'))
    await act(async () => result.current.clearErrors('email'))
    expect(result.current.error).toBe('Something went wrong.')

    await act(async () => result.current.clearErrors())
    expect(result.current.error).toBeNull()
  })
})

describe('react headless useChallenge', () => {
  const props = challengeProps({ purpose: 'login', factor: 'totp', authenticator: { factor: 'totp', id: 'a1', name: 'Phone' } })

  test('loads the props once mounted, and picks their component', async () => {
    const Code = () => null
    server.reply('GET /login/challenge', page('challenge', props))

    const { result } = await render(() => useChallenge('login', { totp: Code }), undefined, { strict: true })
    await act(tick)

    expect(result.current.props).toEqual(props)
    expect(result.current.loading).toBe(false)
    expect(result.current.error).toBeNull()
    expect(result.current.Component).toBe(Code)
  })

  test('has no component before the props, or for a factor it does not know', async () => {
    const slow = server.later()
    server.reply('GET /login/challenge', slow.reply)

    const { result } = await render(() => useChallenge('login', {}), undefined)

    expect(result.current.props).toBeNull()
    expect(result.current.loading).toBe(true)
    expect(result.current.Component).toBeUndefined()

    await act(async () => {
      slow.send(page('challenge', props))
      await tick()
    })
    expect(result.current.Component).toBeUndefined()
  })

  test('posts the code and the authenticator, clears it, and navigates with the latest callback', async () => {
    const first: Destination[] = []
    const latest: Destination[] = []
    server.reply('POST /login/challenge/totp', [200, { status: 'authenticated', redirect: '/dashboard' }])
    const { result, rerender } = await render(navigate => useChallenge('login', {}, { props, navigate }), (to: Destination) => first.push(to))

    await rerender(to => latest.push(to))
    await act(async () => result.current.form.setData('code', '123456'))
    await act(async () => result.current.submit({ remember: true }))

    expect(server.calls[0].body).toEqual({ code: '123456', password: '', trust: false, remember: true, authenticator: 'a1' })
    expect(result.current.form.data.code).toBe('')
    expect(first).toEqual([])
    expect(latest.map(to => to.status)).toEqual(['authenticated'])
  })

  test('drops a load still on its way when unmounted', async () => {
    const slow = server.later()
    server.reply('GET /login/challenge', slow.reply)
    const { result, unmount } = await render(() => useChallenge('login', {}), undefined)

    expect(result.current.loading).toBe(true)
    await unmount()
    slow.send(page('challenge', props))
    await act(tick)

    expect(result.current.props).toBeNull()
    expect(result.current.loading).toBe(true)
  })

  test("shows the message of an answer nothing took, without navigate, only as its own error, and clears the form's on switching", async () => {
    server.reply('POST /login/challenge/totp', [401, { message: 'Unauthenticated.' }], [419, { message: 'CSRF token mismatch.' }])
    server.reply('GET /login/challenge/recovery?authenticator=r1', page('challenge', challengeProps({ purpose: 'login', factor: 'recovery' })))
    const { result } = await render(() => useChallenge('login', {}, { props }), undefined)

    await act(async () => result.current.submit())
    expect(result.current.error).toBe('Unauthenticated.')

    await act(async () => result.current.submit())
    expect(result.current.error).toBe('CSRF token mismatch.')
    expect(result.current.form.error).toBeNull()

    await act(async () => result.current.form.setFormError('Left over.'))
    await act(async () => result.current.switchTo(props.alternatives[0]))
    expect(result.current.error).toBeNull()
    expect(result.current.form.error).toBeNull()
  })

  test('verifies a key, switches, sends and reloads', async () => {
    const key = challengeProps()
    server.reply('POST /confirm/security-key', [422, { message: 'Bad key.', errors: { credential: ['Bad key.'] } }])
    server.reply('GET /confirm/recovery?authenticator=r1', page('confirm', challengeProps({ factor: 'recovery', authenticator: { factor: 'recovery', id: 'r1', name: 'Recovery codes' } })))
    server.reply('POST /confirm/recovery/send', [500, { message: 'Server Error' }])
    const { result } = await render(() => useChallenge('confirm', {}, { props: key }), undefined)

    await act(async () => {
      const verifying = result.current.verifyKey()
      server.browser.prompts[0].resolve({ id: 'key' })
      await verifying
    })
    expect(result.current.form.errors).toEqual({ credential: 'Bad key.' })

    await act(async () => result.current.switchTo(key.alternatives[0]))
    expect(result.current.props?.factor).toBe('recovery')
    expect(result.current.form.errors).toEqual({})

    await act(async () => result.current.send())
    expect(result.current.error).toBe('Server Error')

    await act(async () => result.current.reload())
    expect(server.sent().at(-1)).toBe('GET /confirm/recovery?authenticator=r1')
  })
})

describe('react headless usePasskeyLogin', () => {
  test('offers autofill once mounted, and navigates after a passkey with the latest callback', async () => {
    const first: Destination[] = []
    const latest: Destination[] = []
    server.reply('POST /login/passkey', [200, { status: 'authenticated', redirect: '/dashboard' }])
    const { result, rerender, unmount } = await render(navigate => usePasskeyLogin({ autofill: true, navigate }), (to: Destination) => first.push(to))
    await act(tick)

    expect(result.current.supported).toBe(true)
    expect(server.browser.prompts.map(prompt => prompt.autofill)).toEqual([true])

    await rerender(to => latest.push(to))
    await act(async () => {
      server.browser.prompts[0].resolve({ id: 'passkey' })
      await tick()
      await tick()
    })

    expect(server.calls.at(-1)?.body).toEqual({ credential: { id: 'passkey' }, remember: false })
    expect(first).toEqual([])
    expect(latest.map(to => to.status)).toEqual(['authenticated'])
    expect(result.current.processing).toBe(false)

    await unmount()
  })

  test('shows a refused passkey, reading the latest remember', async () => {
    server.reply('POST /login/passkey', [422, { message: 'Refused.', errors: { credential: ['That passkey is not recognised.'] } }])
    const { result, rerender } = await render(remember => usePasskeyLogin({ remember }), () => false)

    await rerender(() => true)
    await act(async () => {
      result.current.signIn()
      await tick()
    })
    expect(result.current.processing).toBe(true)

    await act(async () => {
      server.browser.prompts[0].resolve({ id: 'passkey' })
      await tick()
      await tick()
    })

    expect(server.calls.at(-1)?.body.remember).toBe(true)
    expect(result.current.error).toBe('That passkey is not recognised.')
    expect(result.current.processing).toBe(false)
  })
})

describe('react headless hooks on the server', () => {
  test('render without a window, loading nothing, and say the challenge is loading', () => {
    // As on a server: none of the browser's globals.
    server.restore()
    expect(typeof window).toBe('undefined')

    const seen: Record<string, unknown> = {}
    const Page = () => {
      const challenge = useChallenge('login', {})
      const given = useChallenge('login', {}, { props })
      const form = useForm({ email: '' })
      const passkey = usePasskeyLogin({ autofill: true })

      Object.assign(seen, { props: challenge.props, loading: challenge.loading, givenLoading: given.loading, processing: form.processing, supported: passkey.supported })

      return createElement('p', null, challenge.loading ? 'Loading' : 'Ready')
    }
    const props = challengeProps({ purpose: 'login' })

    expect(renderToString(createElement(Page))).toBe('<p>Loading</p>')
    expect(seen).toEqual({ props: null, loading: true, givenLoading: false, processing: false, supported: false })
  })
})
