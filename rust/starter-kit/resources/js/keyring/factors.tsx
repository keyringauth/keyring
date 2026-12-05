import type { Challenge, FactorComponent } from '@keyringjs/keyring/react'
import { KeyRound } from 'lucide-react'
import { useEffect, useRef, type FormEvent } from 'react'
import CodeInput, { TOTP_LENGTH } from '@/components/code-input'
import InputError from '@/components/input-error'
import PasswordInput from '@/components/password-input'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Spinner } from '@/components/ui/spinner'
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
    <form onSubmit={submit} className="space-y-6">
      <div className="grid gap-2">
        <Label htmlFor="password">Password</Label>
        <PasswordInput
          id="password"
          name="password"
          required
          autoFocus
          autoComplete="current-password"
          placeholder="Password"
          value={form.data.password}
          onChange={e => form.setData('password', e.target.value)}
        />
        <InputError message={error('password')} />
      </div>

      <Button type="submit" className="w-full" disabled={form.processing}>
        {form.processing && <Spinner />}
        Continue
      </Button>
    </form>
  )
}

/**
 * An authenticator app's code, a recovery code, an emailed code, or a code
 * factor of your own. A code factor's challenge says how many digits its
 * codes have (`length`), and whether one was sent.
 */
function Code({ challenge }: { challenge: Challenge }) {
  const { form, props } = challenge
  const error = useFieldErrors(form.errors)
  const sends = !Array.isArray(props.challenge) && 'sent' in props.challenge
  const recovery = props.factor === 'recovery'
  const length = Number(props.challenge?.length) || (props.factor === 'totp' ? TOTP_LENGTH : 0)
  const code = String(form.data.code ?? '')

  function submit(event: FormEvent) {
    event.preventDefault()
    // A pasted code keeps its spaces ("0369 2387"), so they're dropped
    // here rather than cut off by a length limit.
    challenge.submit({ code: code.replace(/\s+/g, '') })
  }

  if (sends && !props.challenge.sent) {
    return (
      <div className="grid gap-2">
        <Button className="w-full" disabled={form.processing} onClick={() => challenge.send()}>Send me a code</Button>
        <InputError message={error('code')} className="text-center" />
      </div>
    )
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      {recovery || !length ? (
        <div className="grid gap-2">
          <Label htmlFor="code" className="sr-only">{recovery ? 'Recovery code' : 'Code'}</Label>
          <Input
            id="code"
            name="code"
            required
            autoFocus
            autoComplete="one-time-code"
            inputMode={recovery ? 'text' : 'numeric'}
            placeholder={recovery ? 'Enter recovery code' : 'Enter code'}
            value={code}
            onChange={e => form.setData('code', e.target.value)}
          />
          <InputError message={error('code')} />
        </div>
      ) : (
        <div className="flex flex-col items-center justify-center space-y-3 text-center">
          <CodeInput length={length} value={code} onChange={value => form.setData('code', value)} disabled={form.processing} autoFocus aria-label={props.factor === 'totp' ? 'Authenticator app code' : 'Verification code'} />
          <InputError message={error('code')} />
        </div>
      )}

      <Button type="submit" className="w-full" disabled={form.processing || (!recovery && length > 0 && code.length < length)}>
        {form.processing && <Spinner />}
        Continue
      </Button>

      {sends && (
        <div className="text-center text-sm text-muted-foreground">
          <span>Didn’t get it? </span>
          <button
            type="button"
            className="cursor-pointer text-foreground underline decoration-neutral-300 underline-offset-4 transition-colors duration-300 ease-out hover:decoration-current! dark:decoration-neutral-500"
            onClick={() => challenge.send()}
          >
            Send a new code
          </button>
        </div>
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
      <Button variant="outline" className="w-full" onClick={() => challenge.verifyKey()} disabled={challenge.form.processing}>
        {challenge.form.processing ? <Spinner /> : <KeyRound />}
        {challenge.props.factor === 'passkey' ? 'Use my passkey' : 'Use my security key'}
      </Button>
      <InputError message={error('credential')} className="text-center" />
    </div>
  )
}

/** A linked account at an identity provider, on the confirm page: the browser goes there. */
function IdentityProvider({ challenge }: { challenge: Challenge }) {
  const { url, label } = challenge.props.challenge
  const error = useFieldErrors(challenge.form.errors)

  return (
    <div className="grid gap-2">
      <Button variant="outline" className="w-full" asChild>
        <a href={url}>Continue with {label}</a>
      </Button>
      <InputError message={error('sso') ?? error('provider')} className="text-center" />
    </div>
  )
}
