import { fakeBrowser } from './hooks'

// Laravel, for the headless tests: the browser from hooks.ts, with a fetch
// that answers each request by its method and URL. Nothing posts through
// Inertia's router here, so its visits stay empty.
export type Call = { method: string, url: string, body: any, headers: Record<string, string> }

type Reply = [status: number, body?: unknown, headers?: Record<string, string>] | Promise<[status: number, body?: unknown, headers?: Record<string, string>]>

export function fakeServer(globals: Record<string, unknown> = {}) {
  const calls: Call[] = []
  const replies = new Map<string, Array<(body: any) => Reply>>()

  const browser = fakeBrowser({
    fetch: async (url: string, init: RequestInit) => {
      // As a real fetch does, before sending anything.
      if ((init.method === 'GET' || init.method === 'HEAD') && init.body !== undefined && init.body !== null) {
        throw new TypeError('Request with GET/HEAD method cannot have body.')
      }

      const body = init.body === undefined ? undefined : JSON.parse(init.body as string)
      const key = `${init.method} ${url}`

      calls.push({ method: init.method!, url, body, headers: init.headers as Record<string, string> })

      // A reply is used once, unless it's the last one for its request.
      const queue = replies.get(key) ?? []
      const reply = queue.length > 1 ? queue.shift()! : queue[0]
      const [status, data, headers] = reply ? await reply(body) : key.endsWith('/options') ? [200, { options: { challenge: 'login' } }] : [404, { message: `No reply for ${key}` }]

      return new Response(data === undefined ? null : JSON.stringify(data), { status, headers })
    },
    ...globals,
  })

  return {
    browser,
    calls,
    /** Answer `METHOD url` with this, in order, the last one from then on. */
    reply(key: string, ...answers: Array<Reply | ((body: any) => Reply)>) {
      replies.set(key, answers.map(answer => typeof answer === 'function' ? answer : () => answer))
    },
    /** A reply that waits until the test sends it. */
    later() {
      let send!: (reply: [number, unknown?]) => void
      const reply = new Promise<[number, unknown?]>(resolve => (send = resolve))

      return { reply: () => reply, send }
    },
    sent: () => calls.filter(call => !call.url.endsWith('/options')).map(({ method, url }) => `${method} ${url}`),
    restore: () => browser.restore(),
  }
}

/** The answer to `GET` on a challenge page. */
export const page = (name: string, props: unknown) => [200, { page: name, props }] as [number, unknown]
