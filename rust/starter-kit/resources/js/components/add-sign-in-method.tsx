import { beginEnrollment, confirmEnrollment, isWebAuthn, type Authenticator } from '@keyringjs/keyring/react'
import { useState, type FormEvent } from 'react'
import { Button } from '@/components/ui/button'
import { Field, InputError } from '@/components/ui/input'
import { attempt, factorNames, refresh, type Errors } from '@/keyring/requests'

/** What adding one gives back: recovery codes made with it, and the page to carry on to. */
export interface Added {
  authenticator?: Authenticator
  recoveryCodes?: string[]
  continue?: string
}

const descriptions: Record<string, string> = {
  passkey: 'Sign in with your fingerprint, face or screen lock, without a password.',
  'security-key': 'A key you plug in or tap, as a second step.',
  totp: 'A code from an app such as 1Password or Google Authenticator, as a second step.',
  'email-code': "A code emailed to you. It isn't a second factor: sign-in only asks for it while you have no passkey or authenticator app.",
  recovery: 'Codes to get back in if you lose your other methods.',
}

/**
 * Adding a sign-in method, through Keyring's enrollment routes: one step
 * for a passkey or a security key, two for an authenticator app or emailed
 * codes (scan, then type a code), and recovery codes shown before they're
 * saved. `passwordToAdd` names the factors that take the current password.
 */
export default function AddSignInMethod({ enrollable, passwordToAdd, onAdded }: { enrollable: string[], passwordToAdd: string[], onAdded: (added: Added) => void }) {
  const [factor, setFactor] = useState<string | null>(null)

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2">
        {enrollable.filter(key => key !== 'sso').map(key => (
          <button
            key={key}
            type="button"
            className={`rounded-md border bg-card p-4 text-left hover:border-primary ${factor === key ? 'border-primary' : ''}`}
            onClick={() => setFactor(factor === key ? null : key)}
          >
            <span className="block font-medium">{key === 'recovery' ? 'New recovery codes' : `Add ${(factorNames[key] ?? key).toLowerCase()}`}</span>
            <span className="block text-sm text-muted">{descriptions[key]}</span>
          </button>
        ))}
      </div>

      {factor && (
        <Enroll
          key={factor}
          factor={factor}
          needsPassword={passwordToAdd.includes(factor)}
          onDone={(added) => {
            setFactor(null)
            onAdded(added)
            refresh(['methods'])
          }}
        />
      )}
    </div>
  )
}

function Enroll({ factor, needsPassword, onDone }: { factor: string, needsPassword: boolean, onDone: (added: Added) => void }) {
  const [password, setPassword] = useState('')
  const [name, setName] = useState('')
  const [code, setCode] = useState('')
  const [enrollment, setEnrollment] = useState<Record<string, any> | null>(null)
  const [errors, setErrors] = useState<Errors>({})
  const [busy, setBusy] = useState(false)
  const named = factor !== 'recovery'

  async function begin(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    const { result, errors } = await attempt(() => beginEnrollment(factor, {
      ...(password && { password }),
      ...(name && { name }),
    }))
    setErrors(errors ?? {})

    if (!result) {
      setBusy(false)
      return
    }

    // A passkey or security key needs nothing more from the user: the
    // browser's prompt opens now.
    if (isWebAuthn(result.enrollment)) {
      await confirm(result.enrollment)
    } else {
      setEnrollment(result.enrollment)
    }

    setBusy(false)
  }

  async function confirm(started: Record<string, any>) {
    setBusy(true)
    const { result, errors } = await attempt(() => confirmEnrollment(factor, started, {
      // Emailed codes come as "2124 0585", and are pasted that way.
      ...(code && { code: code.replace(/\s+/g, '') }),
      ...(named && name && { name }),
    }))
    setBusy(false)
    setErrors(errors ?? {})

    if (result) {
      // New recovery codes were shown before they were confirmed, so only
      // the ones another factor came with are shown now.
      onDone(result)
    }
  }

  function submitCode(event: FormEvent) {
    event.preventDefault()
    void confirm(enrollment!)
  }

  if (enrollment === null) {
    return (
      <form onSubmit={begin} className="grid max-w-md gap-4 rounded-md border bg-card p-4">
        {named && <Field id="method-name" label="Name (optional)" maxLength={64} placeholder={factorNames[factor]} value={name} onChange={e => setName(e.target.value)} error={errors.name} />}
        {needsPassword && <Field id="method-password" label="Your current password" type="password" required autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} error={errors.password} />}
        <InputError message={errors.credential ?? errors.authenticator ?? errors.code ?? (errors.password || errors.name ? null : errors.message)} />
        <Button type="submit" className="justify-self-start" disabled={busy}>{factor === 'recovery' ? 'Make new codes' : 'Continue'}</Button>
      </form>
    )
  }

  if (factor === 'recovery') {
    return (
      <div className="grid max-w-md gap-4 rounded-md border bg-card p-4">
        <p className="text-sm">Save these somewhere safe. Each one works once, and they replace any you had.</p>
        <RecoveryCodeList codes={enrollment.codes ?? []} />
        <InputError message={errors.authenticator ?? errors.message} />
        <Button className="justify-self-start" disabled={busy} onClick={() => void confirm(enrollment)}>I've saved them</Button>
      </div>
    )
  }

  return (
    <form onSubmit={submitCode} className="grid max-w-md gap-4 rounded-md border bg-card p-4">
      {enrollment.qr ? (
        <>
          <p className="text-sm">Scan this with your authenticator app, then type the code it shows.</p>
          {/* An SVG Keyring made on the server. */}
          <div className="size-48 rounded bg-white p-2 [&>svg]:size-full" dangerouslySetInnerHTML={{ __html: enrollment.qr }} />
          <p className="text-xs break-all text-muted">Or enter the key: <code>{enrollment.secret}</code></p>
        </>
      ) : (
        <p className="text-sm">We've emailed you a code. Type it here.</p>
      )}
      <Field id="method-code" label="Code" required autoFocus autoComplete="one-time-code" inputMode="numeric" value={code} onChange={e => setCode(e.target.value)} error={errors.code} />
      <InputError message={errors.authenticator ?? errors.password ?? (errors.code ? null : errors.message)} />
      <Button type="submit" className="justify-self-start" disabled={busy}>Confirm</Button>
    </form>
  )
}

export function RecoveryCodeList({ codes }: { codes: string[] }) {
  return (
    <ul className="grid grid-cols-2 gap-1 rounded bg-background p-3 font-mono text-sm">
      {codes.map(code => <li key={code}>{code}</li>)}
    </ul>
  )
}
