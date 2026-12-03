import type { Challenge, FactorComponent } from '@keyringjs/keyring/react'
import { useEffect, useRef, type FormEvent } from 'react'
import { Button } from '@/components/ui/button'
import { Field, InputError } from '@/components/ui/input'
import { useFieldErrors } from '@/lib/errors'

/**
 * The challenge and confirm pages' component for each factor, by its key.
 * Add a line here when you add a factor on the server; one without a
 * component gets `fallback()`.
 *
 * Each shows its field's error from the form's last submit, or else the
 * one Keyring flashed on a redirect: a code it wouldn't send yet (`429`),
 * or a step-up sent back to its start.
 */
export const factors: Record<string, FactorComponent> = {
  password: Password,
  totp: Code,
  'email-code': Code,
  recovery: Code,
  passkey: SecurityKey,
  'security-key': SecurityKey,
  sso: IdentityProvider,
}

/** A key's prompt when the challenge has WebAuthn options, a code otherwise. */
export function fallback(challenge: Challenge): FactorComponent {
  return challenge.props.challenge?.options ? SecurityKey : Code
}

function Password({ challenge }: { challenge: Challenge }) {
  const { form } = challenge
  const error = useFieldErrors(form.errors)

  function submit(event: FormEvent) {
    event.preventDefault()
    challenge.submit()
  }

  return (
    <form onSubmit={submit} className="grid gap-4">
      <Field id="password" label="Password" type="password" required autoFocus autoComplete="current-password" value={form.data.password} onChange={e => form.setData('password', e.target.value)} error={error('password')} />
      <Button type="submit" disabled={form.processing}>Continue</Button>
    </form>
  )
}

/** An authenticator app's code, a recovery code, an emailed code, or a code factor of your own. */
function Code({ challenge }: { challenge: Challenge }) {
  const { form, props } = challenge
  const error = useFieldErrors(form.errors)
  const sends = !Array.isArray(props.challenge) && 'sent' in props.challenge
  const recovery = props.factor === 'recovery'

  function submit(event: FormEvent) {
    event.preventDefault()
    // A pasted code keeps its spaces ("0369 2387"), so they're dropped
    // here rather than cut off by a length limit.
    challenge.submit({ code: String(form.data.code).replace(/\s+/g, '') })
  }

  if (sends && !props.challenge.sent) {
    return (
      <div className="grid gap-2">
        <Button onClick={() => challenge.send()}>Send me a code</Button>
        <InputError message={error('code')} />
      </div>
    )
  }

  return (
    <form onSubmit={submit} className="grid gap-4">
      <Field
        id="code"
        label={recovery ? 'Recovery code' : 'Code'}
        required
        autoFocus
        autoComplete="one-time-code"
        inputMode={recovery ? 'text' : 'numeric'}
        value={form.data.code}
        onChange={e => form.setData('code', e.target.value)}
        error={error('code')}
      />
      <Button type="submit" disabled={form.processing}>Continue</Button>
      {sends && (
        <button type="button" className="text-sm text-muted underline" onClick={() => challenge.send()}>Send a new code</button>
      )}
    </form>
  )
}

/** A passkey or security key: the browser's prompt opens straight away. */
function SecurityKey({ challenge }: { challenge: Challenge }) {
  const started = useRef(false)
  const error = useFieldErrors(challenge.form.errors)

  useEffect(() => {
    // Once, under StrictMode too.
    if (!started.current) {
      started.current = true
      void challenge.verifyKey()
    }
  }, [challenge])

  return (
    <div className="grid gap-2">
      <Button onClick={() => challenge.verifyKey()} disabled={challenge.form.processing}>
        {challenge.props.factor === 'passkey' ? 'Use my passkey' : 'Use my security key'}
      </Button>
      <InputError message={error('credential')} />
    </div>
  )
}

/** A linked account at an identity provider, on the confirm page: the browser goes there. */
function IdentityProvider({ challenge }: { challenge: Challenge }) {
  const { url, label } = challenge.props.challenge
  const error = useFieldErrors(challenge.form.errors)

  return (
    <div className="grid gap-2">
      <a href={url} className="rounded-md border px-4 py-2 text-center text-sm hover:bg-background">Continue with {label}</a>
      <InputError message={error('sso') ?? error('provider')} />
    </div>
  )
}
