/*
 * Who can change an account, as lists of steps in sequences.json.
 *
 * Each step is what someone means to do, and whether it works. Confirming
 * it's them on the way isn't a step: whoever is asked to does so with what
 * they have. A runner names the ones its version doesn't pass yet in
 * KEYRING_CONTRACT_PENDING.
 */
import { describe, expect, test } from 'bun:test'
import { Browser, type Answer } from '../src/browser'
import { signUpWithProvider } from '../src/flows'
import { addRecoveryCodes, addTotp, codesTo, createUser, latestLinkTo, mailTo, rename, support, type User } from '../src/hooks'
import { type Account, PROVIDER, signIn } from '../src/idp'
import { VirtualPasskey } from '../src/passkey'
import { totp } from '../src/totp'
import sequences from './sequences.json'

const DAY = 86_400
const MONTH = 30 * DAY
const WAITS: Record<string, number> = { 'twenty minutes pass': 1_200, 'a day passes': DAY, 'six days and 23 hours pass': 7 * DAY - 3_600, 'a week passes': 7 * DAY + 7_200 }

/** How long one may take, in milliseconds. A week is a hundred requests for each browser (see wait()), so more than the run scripts give a test. */
const LONGEST = 180_000

/** What the app has called the suite's provider since. */
const RENAMED = 'renamed'

type Who = 'owner' | 'intruder'

/** Something that proves something, whoever has it. */
type Method = { id?: string } & ({ kind: 'app', secret: string } | { kind: 'key', key: VirtualPasskey } | { kind: 'provider', as: Account } | { kind: 'codes', codes: string[] })

/**
 * What not every version has, and how to tell: a route it doesn't have is a
 * 404, or a 405 where another method has the same path. A sequence that
 * needs one of them is skipped, and says so.
 */
const has = async (method: 'get' | 'delete', path: string) => (await new Browser()[method](path)).status === 401
const MAILED = 'signing in by mail'
const FEATURES: Record<string, boolean> = {
  'another address': await has('get', '/user/email'),
  'no password': await has('delete', '/user/password'),
  // The header that makes the suite's provider another one, as the app may have by then.
  'other providers': (await Promise.all(['gone', RENAMED].map(async provider => JSON.stringify((await new Browser().get('/login', { 'X-Keyring-Test-Provider': provider })).body?.props?.providers ?? [])))).every(providers => !providers.includes(`"${PROVIDER}"`)),
  // A hook, so it's there when only a POST is right.
  'a password from support': (await new Browser().get('/_keyring-test/support')).status === 405,
  [MAILED]: Boolean((await new Browser().get('/login')).body?.props?.emailSignIn),
}

const word = () => `saffron kettle ${crypto.randomUUID().slice(0, 8)}`
const proofs = (kind: Method['kind']) => ({ app: 'totp', key: 'passkey', provider: 'sso', codes: 'recovery' })[kind]

/** One for which the suite's provider is as X-Keyring-Test-Provider says: one that never says when, one the app dropped, or one with another name by now. */
class StoryBrowser extends Browser {
  provider: string | null = null

  protected override fetch(method: Parameters<Browser['request']>[0], path: string, body: string | undefined, headers: Record<string, string>): Promise<Answer> {
    return super.fetch(method, path, body, { ...this.provider && { 'X-Keyring-Test-Provider': this.provider }, ...headers })
  }

  override copy(userAgent = this.userAgent): StoryBrowser {
    return Object.assign(new StoryBrowser(this.base, userAgent, this.transport), { cookies: new Map([...this.cookies].map(([name, cookie]) => [name, { ...cookie }])), clock: this.clock, token: this.token, provider: this.provider })
  }
}

class Person {
  browser: Browser | null = null
  password: string | null = null
  methods = new Map<string, Method>()
  /** The addresses whose mail they read. */
  reads = new Set<string>()
}

class Story {
  /** Seconds that everyone's clock is ahead. */
  clock = 0
  email = ''
  has = new Set<string>()
  token: string | null = null
  /** The links to let another address go and to undo it, as they were mailed to the one before. */
  move: { from: string, to: string, agree: string | null, undo: string } | null = null
  provider: string | null = null
  people: Record<Who, Person> = { owner: new Person(), intruder: new Person() }

  /** The suite's provider, as the app knows it. */
  get providerName(): string {
    return this.provider === RENAMED ? RENAMED : PROVIDER
  }

  newBrowser(): Browser {
    return Object.assign(new StoryBrowser(), { clock: this.clock, provider: this.provider })
  }

  /** A session that nobody uses for two hours is over, so it's used. */
  async wait(seconds: number): Promise<void> {
    const browsers = Object.values(this.people).map(person => person.browser).filter(browser => browser !== null)

    for (let left = seconds; left > 0; left -= 6_600) {
      for (const browser of browsers) {
        seconds > 60 && await browser.get('/user/sessions').catch(() => browser.get('/user/sessions'))
        browser.travel(Math.min(left, 6_600))
      }
    }

    this.clock += seconds
  }

  /** A month in which nobody's here, and no session is left. */
  async stayAway(): Promise<void> {
    this.people.owner.browser = null
    await this.wait(MONTH)
  }

  /** The account as the model has it, and then who has what. */
  async begin(account: string, intruder: string): Promise<void> {
    const { owner, intruder: other } = this.people

    if (account.includes('provider') || account.startsWith('a passkey')) {
      const subject = `sequence-${crypto.randomUUID()}`
      const as = { subject, email: `${subject}@idp.test` }
      this.email = as.email
      owner.browser = this.newBrowser()
      expect((await signUpWithProvider(owner.browser, as)).status).toBe(200)
      owner.methods.set('provider', { kind: 'provider', as })
      await this.name('owner', 'provider')
      // As old as the account, and older than what's added to it.
      await (account.startsWith('a new') ? this.wait(300) : this.stayAway())

      if (account.includes('a password')) {
        expect(await this.take('owner signs in with provider')).toBe(true)
        expect(await this.take('owner sets a password')).toBe(true)
        owner.browser = null
        await this.wait(account.endsWith('of six days') ? 6 * DAY : MONTH)
      }

      const kinds = { 'a provider and an app': ['app'], 'a provider that never says when, and an app': ['app'], 'a provider, an app and a passkey': ['app', 'key'], 'a passkey alone': ['key'] }[account] as ('app' | 'key')[] | undefined

      if (kinds) {
        expect(await this.take('owner signs in with provider')).toBe(true)

        for (const kind of kinds) {
          expect(await this.add('owner', kind, kind)).toBe(true)
        }

        await this.stayAway()
      }

      if (account === 'a passkey alone') {
        expect(await this.take('owner signs in with key')).toBe(true)
        expect(await this.take('owner removes provider')).toBe(true)
        owner.methods.delete('provider')
        await this.stayAway()
      }
    } else {
      const user: User = await createUser()
      const added = { addedDaysAgo: account.includes('yesterday') ? 1 : 30 }
      this.email = user.email
      owner.password = user.password
      owner.reads.add(user.email)

      if (account.includes('app') && !account.includes('address')) {
        owner.methods.set('app', { kind: 'app', secret: (await addTotp(user, added)).secret })
      } else if (account.includes('passkey')) {
        owner.methods.set('key', { kind: 'key', key: await VirtualPasskey.for(user, added) })
      }

      owner.methods.size > 0 && owner.methods.set('codes', { kind: 'codes', codes: await addRecoveryCodes(user, added) })

      if (account.includes('an address')) {
        expect(await this.take('owner signs in with password')).toBe(true)
        expect(await this.take('owner removes password')).toBe(true)
        expect(account === 'only an address' || await this.add('owner', 'app', 'app')).toBe(true)
        await this.stayAway()
      }
    }

    owner.reads.add(this.email)

    // Only now, as they could have added nothing with one that never says when.
    if (account.includes('never says when')) {
      this.provider = 'never'
    } else if (account.includes('under another name')) {
      this.provider = RENAMED
    } else if (account.includes('that\'s gone')) {
      this.provider = 'gone'
      this.ids.set('gone', this.ids.get('provider')!)
      owner.methods.delete('provider')
    }

    this.has = new Set(owner.methods.keys())
    const start = ['key', 'provider'].find(name => owner.methods.has(name) && (!owner.password || account === 'a provider and a password of six days')) ?? (owner.password ? 'password' : 'a mailed code')

    if (!account.startsWith('a new')) {
      expect(await this.take(`owner signs in with ${start}`)).toBe(true)
    }

    for (const name of owner.methods.keys()) {
      await this.name('owner', name)
    }

    if (intruder === 'a copied session') {
      other.browser = owner.browser!.copy('Intruder')
    } else if (intruder === 'a stale copied session') {
      await this.wait(1_200)
      other.browser = owner.browser!.copy('Intruder')
    } else if (intruder === 'the password') {
      other.password = owner.password
    } else if (intruder === 'the mailbox') {
      other.reads.add(this.email)
    } else if (intruder === 'a code from the app') {
      other.methods.set('app', owner.methods.get('app')!)
    } else if (intruder === 'a stolen phone') {
      for (const name of ['app', 'key'].filter(name => owner.methods.has(name))) {
        other.methods.set(name, owner.methods.get(name)!)
        owner.methods.delete(name)
      }
    }
  }

  /** Find a method's ID where the user can see it: on the page that asks for one, or as it's added. */
  ids = new Map<string, string>()

  async name(who: Who, name: string): Promise<void> {
    const method = this.people[who].methods.get(name)
    this.has.add(name)

    if (!method || method.kind === 'codes' || this.ids.has(name)) {
      return
    }

    // A browser of its own, as looking for it begins a sign in.
    const browser = this.newBrowser()
    browser.travel(1_200)
    await this.start(browser, this.people[who], method.kind === 'app' ? (this.people[who].password ? 'password' : 'provider') : method.kind === 'key' && this.people[who].password ? 'password' : name)

    for (const path of ['/login/challenge', '/confirm']) {
      const props = (await browser.get(path)).body?.props
      const found = [props?.authenticator, ...props?.alternatives ?? []].find((one: any) => one?.factor === proofs(method.kind))
      found?.id && this.ids.set(name, found.id)
    }
  }

  /** Begin signing in, with a password or with what does so alone. */
  async start(browser: Browser, person: Person, name: string): Promise<Answer> {
    if (name === 'a mailed code') {
      const before = (await codesTo(this.email, 0)).length
      await browser.post('/login/email-code/send', { email: this.email })

      return browser.post('/login/email-code', { code: await this.mailedCode(person, before) })
    }

    if (name === 'password') {
      return browser.post('/login', { email: this.email, password: person.password ?? 'somebody else\'s by now' })
    }

    const method = person.methods.get(name)

    if (method?.kind === 'provider') {
      const away = await browser.get(`/auth/${this.providerName}/redirect`)

      return browser.get(signIn(away.body.url, { ...method.as, clock: browser.clock }))
    }

    if (method?.kind === 'key') {
      return browser.post('/login/passkey', { credential: await method.key.assert((await browser.get('/login/passkey/options')).body.options) })
    }

    // Codes and apps start nothing.
    return browser.get('/login/challenge')
  }

  /** The next code, for whoever reads the mail. */
  async mailedCode(person: Person, before: number): Promise<string> {
    const codes = await codesTo(this.email, before + 1)

    return person.reads.has(this.email) && codes.length > before ? codes.at(-1)! : '00000000'
  }

  /**
   * Answer the page that asks for more with what they have, until it's
   * enough or they have nothing that it asks for.
   */
  async answer(who: Who, page: '/login/challenge' | '/confirm'): Promise<boolean> {
    const person = this.people[who]
    const browser = person.browser!

    for (let step = 0; step < 4; step++) {
      const shown = await browser.get(page)
      const props = shown.body?.props

      if (shown.status !== 200 || !props) {
        return false
      }

      const answer = await this.prove(person, browser, page, [props.authenticator, ...props.alternatives])

      if (answer?.status !== 202) {
        return answer?.status === 200
      }
    }

    return false
  }

  /** The first that's asked for and that they have. */
  async prove(person: Person, browser: Browser, page: string, offered: { factor: string, id: string | null }[]): Promise<Answer | null> {
    for (const { factor, id } of offered) {
      if (factor === 'password' && person.password) {
        const answer = await browser.post(`${page}/password`, { password: person.password })

        if (answer.status < 300) {
          return answer
        }
      }

      if (factor === 'email-code' && person.reads.has(this.email)) {
        const before = (await codesTo(this.email, 0)).length
        await browser.post(`${page}/email-code/send`)

        return browser.post(`${page}/email-code`, { code: await this.mailedCode(person, before) })
      }

      for (const [name, method] of person.methods) {
        if (proofs(method.kind) !== factor || !this.has.has(name) || (id && this.ids.has(name) && this.ids.get(name) !== id)) {
          continue
        }

        if (method.kind === 'provider') {
          const away = await browser.get(`/confirm/sso/redirect?authenticator=${id}`)

          return browser.get(signIn(away.body.url, { ...method.as, clock: browser.clock }))
        }

        if (method.kind === 'key') {
          const { options } = (await browser.get(`${page}/passkey?authenticator=${id}`)).body.props.challenge

          return browser.post(`${page}/passkey`, { credential: await method.key.assert(options), authenticator: id })
        }

        return browser.post(`${page}/${factor}`, { code: method.kind === 'codes' ? method.codes.shift() : await totp(method.secret, Date.now() / 1000 + browser.clock), authenticator: id })
      }
    }

    return null
  }

  /** Do something, and confirm it's them first when that's asked. */
  async ask(who: Who, request: (browser: Browser) => Promise<Answer>): Promise<Answer | null> {
    const { browser } = this.people[who]
    const answer = browser && await request(browser)

    return answer?.status === 423 && await this.answer(who, '/confirm') ? request(browser!) : answer
  }

  async add(who: Who, kind: 'app' | 'key' | 'provider', name: string): Promise<boolean> {
    const person = this.people[who]
    const factor = proofs(kind)
    const password = person.password ? { password: person.password } : {}
    let begun = await this.ask(who, browser => browser.post(`/user/authenticators/${factor}`, kind === 'provider' ? { provider: this.providerName } : {}))

    // Only where it's asked for.
    if (begun?.status === 422 && begun.body.errors?.password) {
      begun = await this.ask(who, browser => browser.post(`/user/authenticators/${factor}`, { ...kind === 'provider' ? { provider: this.providerName } : {}, ...password }))
    }

    if (begun?.status !== 200) {
      return false
    }

    const browser = person.browser!
    let method: Method
    let added: Answer

    if (kind === 'provider') {
      const subject = `sequence-${crypto.randomUUID()}`
      const as = { subject, email: `${subject}@idp.test` }
      method = { kind, as }
      added = await browser.get(signIn(begun.body.enrollment.url, { ...as, clock: browser.clock }))
    } else if (kind === 'app') {
      const { secret } = begun.body.enrollment
      method = { kind, secret }
      added = await browser.post(`/user/authenticators/totp/confirm`, { code: await totp(secret, Date.now() / 1000 + browser.clock) })
    } else {
      const key = await VirtualPasskey.create()
      method = { kind, key }
      added = await browser.post(`/user/authenticators/passkey/confirm`, { credential: await key.attest(begun.body.enrollment.options) })
    }

    expect(added.status).toBe(200)
    person.methods.set(name, method)
    this.has.add(name)
    this.ids.set(name, added.body.authenticator.id)
    added.body.recoveryCodes && this.newCodes(who, added.body.recoveryCodes)

    return true
  }

  newCodes(who: Who, codes: string[]): void {
    this.people.owner.methods.delete('codes')
    this.people.intruder.methods.delete('codes')
    this.people[who].methods.set('codes', { kind: 'codes', codes })
    this.has.add('codes')
  }

  async setPassword(who: Who): Promise<boolean> {
    const person = this.people[who]
    const password = word()
    const send = (browser: Browser) => browser.put('/user/password', { ...person.password ? { current_password: person.password } : {}, password, password_confirmation: password })
    const worked = (await this.ask(who, send))?.status === 200

    if (worked) {
      this.people.owner.password = this.people.intruder.password = null
      person.password = password
    }

    return worked
  }

  async remove(who: Who, name: string, isSigned: boolean): Promise<boolean> {
    const person = this.people[who]
    const id = this.ids.get(name)

    if (!id) {
      throw new Error(`Nobody knows the ID of ${name}.`)
    }

    const password = person.password ? { password: person.password } : {}
    let proof = {}

    if (isSigned) {
      const options = await this.ask(who, browser => browser.post('/user/authenticators/passkey/proof-options', { action: 'remove', target: id }))
      const key = [...person.methods.values()].find(method => method.kind === 'key' && options?.body?.options?.allowCredentials?.some((one: any) => one.id === method.key.id))

      if (options?.status !== 200 || key?.kind !== 'key') {
        return false
      }

      proof = { proof: { factor: 'passkey', credential: await key.key.assert(options.body.options) } }
    }

    return (await this.ask(who, browser => browser.delete(`/user/authenticators/${id}`, { ...password, ...proof })))?.status === 200
  }

  async removePassword(who: Who): Promise<boolean> {
    const { password } = this.people[who]
    const worked = (await this.ask(who, browser => browser.delete('/user/password', password ? { current_password: password } : {})))?.status === 200

    if (worked) {
      this.people.owner.password = this.people.intruder.password = null
    }

    return worked
  }

  /** Support takes a method of theirs off, which ends no session, or chose a password for the owner and tells them, which ends every one. */
  async support(step: string): Promise<boolean> {
    const taken = step.match(/^support takes (.*) off$/)?.[1]

    if (taken) {
      await support({ email: this.email }, { removes: proofs((this.people.owner.methods.get(taken) ?? this.people.intruder.methods.get(taken))!.kind) })
      this.has.delete(taken)

      return true
    }

    const removesAll = step.includes('takes everything off')
    const { owner, intruder } = this.people
    owner.password = await support({ email: this.email }, { ...removesAll && { removes: 'all' }, setsPassword: true })
    intruder.password = null
    owner.browser = intruder.browser = null
    removesAll && this.has.clear()

    return true
  }

  /** As an administrator, to see what that user sees, and back. It may ask for a level first, and then for a recent proof of it. */
  async impersonate(who: Who): Promise<boolean> {
    await rename({ email: this.email }, 'Admin Robin')
    const other = await createUser({ name: 'Taylor' })
    let answer = await this.ask(who, browser => browser.post(`/impersonate/${other.id}`))
    answer = answer?.status === 423 ? await this.ask(who, browser => browser.post(`/impersonate/${other.id}`)) : answer

    if (answer?.status !== 200) {
      return false
    }

    expect((await this.people[who].browser!.delete('/impersonate')).status).toBe(200)

    return true
  }

  /** Ask for one that they read the mail at, and say yes there. */
  async askToMove(who: Who): Promise<boolean> {
    const to = `moved-${crypto.randomUUID()}@example.test`
    const asked = await this.ask(who, browser => browser.post('/user/email', { email: to }))

    if (asked?.status !== 200) {
      return false
    }

    this.people[who].reads.add(to)
    const links = await this.linksTo(this.email)
    this.move = { from: this.email, to, agree: links.find(link => link.includes('/confirm/')) ?? null, undo: links.find(link => link.includes('/revert/'))! }
    const agree = (await latestLinkTo(to, '/email-changes/'))!

    return this.follow(this.people[who].browser!, agree, 'email-change-confirmed')
  }

  /** The links in the newest email with one that undoes another address. */
  async linksTo(email: string): Promise<string[]> {
    for (let attempt = 0; attempt < 40; attempt++) {
      const mail = (await mailTo(email)).filter(sent => `${sent.text}${sent.html}`.includes('/revert/') && !`${sent.text}${sent.html}`.includes(this.move?.undo ?? 'none before')).at(-1)

      if (mail) {
        return [...`${mail.text}\n${mail.html}`.matchAll(/\/email-changes\/[^\s"'<>)\]]+/g)].map(match => match[0])
      }

      await Bun.sleep(50)
    }

    return []
  }

  /** Open a mailed link and press its button. The account has its new address once that says so. */
  async follow(browser: Browser, link: string, ...fine: string[]): Promise<boolean> {
    const page = await browser.get(link)
    const answer = page.status === 200 ? await browser.post(page.body.props.url, { token: page.body.props.token }) : page

    if (answer.body?.status === 'email-changed') {
      this.email = this.move!.to
    }

    return answer.status === 200 && ['email-changed', ...fine].includes(answer.body?.status)
  }

  async take(step: string): Promise<boolean> {
    if (WAITS[step]) {
      await this.wait(WAITS[step])

      return true
    }

    // A code from an app works once, so each step has a next one.
    await this.wait(31)

    if (step.startsWith('support ')) {
      return this.support(step)
    }

    const [, who, what] = step.match(/^(owner|intruder) (.*)$/) as unknown as [string, Who, string]
    const person = this.people[who]
    let match: RegExpMatchArray | null

    if ((match = what.match(/^loses (.*)$/))) {
      return person.methods.delete(match[1]!)
    }

    if ((match = what.match(/^signs in with (.*)$/))) {
      const before = person.browser
      person.browser = this.newBrowser()
      const answer = await this.start(person.browser, person, match[1]!)
      const worked = answer.status === 200 && answer.body.status !== undefined ? true : answer.status === 202 && await this.answer(who, '/login/challenge')
      // Nothing happened to the one they had.
      person.browser = worked ? person.browser : before

      return worked
    }

    if ((match = what.match(/^adds (.*new (key|app|provider))$/))) {
      return this.add(who, match[2] as 'key' | 'app' | 'provider', match[1]!)
    }

    if (what === 'removes password') {
      return this.removePassword(who)
    }

    if ((match = what.match(/^(signs to remove|removes) (.*)$/))) {
      const worked = await this.remove(who, match[2]!, match[1] !== 'removes')
      worked && this.has.delete(match[2]!)

      return worked
    }

    switch (what) {
      case 'makes new codes': {
        const begun = await this.ask(who, browser => browser.post('/user/authenticators/recovery'))
        const saved = begun?.status === 200 && await person.browser!.post('/user/authenticators/recovery/confirm', { code: 'saved' })
        saved && saved.status === 200 && this.newCodes(who, begun!.body.enrollment.codes)

        return saved !== false && saved.status === 200
      }
      case 'sets a password':
      case 'changes the password':
        return this.setPassword(who)
      case 'asks for another address':
        return this.askToMove(who)
      case 'cancels the other address': {
        const worked = (await this.ask(who, browser => browser.delete('/user/email')))?.status === 200
        this.move = worked ? null : this.move

        return worked
      }
      case 'gets into somebody else\'s account':
        return this.impersonate(who)
      case 'lets the address go':
        return this.move?.agree != null && person.reads.has(this.move.from) && this.follow(this.newBrowser(), this.move.agree)
      case 'undoes the other address': {
        const worked = this.move != null && person.reads.has(this.move.from) && await this.follow(this.newBrowser(), this.move.undo, 'email-change-reverted')
        this.email = worked ? this.move!.from : this.email

        return worked
      }
      case 'signs out everyone else':
        return (await this.ask(who, browser => browser.delete('/user/sessions')))?.status === 200
      case 'asks for a reset link': {
        const sent = (await mailTo(this.email, 0)).length
        const answer = await this.newBrowser().post('/forgot-password', { email: this.email })
        await mailTo(this.email, sent + 1)
        this.token = (await latestLinkTo(this.email, '/reset-password/'))?.match(/reset-password\/([0-9a-f]{64})/)?.[1] ?? null

        return answer.status === 200
      }
      case 'resets the password': {
        const password = word()
        const answer = this.token && person.reads.has(this.email) && await this.newBrowser().post('/reset-password', { token: this.token, email: this.email, password, password_confirmation: password })
        const worked = answer ? answer.status === 200 : false

        if (worked) {
          this.token = null
          this.people.owner.password = this.people.intruder.password = null
          person.password = password
        }

        return worked
      }
      default:
        throw new Error(`Nobody knows how to do "${step}".`)
    }
  }
}

/** The sequences the version under test doesn't pass yet, by name, with why: a line each, as "why|name". */
const PENDING = new Map((process.env.KEYRING_CONTRACT_PENDING ?? '').split('\n').filter(Boolean).map(line => {
  const [why, ...name] = line.split('|')

  return [name.join('|'), why]
}))

describe('sequences', () => {
  for (const { name, needs = [], account, intruder, steps } of sequences as { name: string, needs?: string[], account: string, intruder: string, steps: [string, boolean][] }[]) {
    const missing = needs.filter(need => !FEATURES[need])
    const why = missing.length > 0 ? `there's no "${missing.join('" or "')}" here`
      // It gives every account another way in, which the rest don't count on.
      : FEATURES[MAILED] && !needs.includes(MAILED) ? 'this is for an app without signing in by mail'
      : PENDING.get(name)

    test.skipIf(why !== undefined)(`${name} (${account}, ${intruder})${why !== undefined ? `, as ${why}` : ''}`, async () => {
      const story = new Story()
      await story.begin(account, intruder)
      const went: string[] = []

      for (const [step, works] of steps) {
        went.push(`${step}: ${await story.take(step) ? 'works' : 'refused'}`)
        expect(went, 'up to the last of these').toEqual([...went.slice(0, -1), `${step}: ${works ? 'works' : 'refused'}`])
      }
    }, LONGEST)
  }
})
