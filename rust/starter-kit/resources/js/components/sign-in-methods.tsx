import { makeDefault, removeAuthenticator, renameAuthenticator, type Authenticator } from '@keyringjs/keyring/react'
import { useState, type FormEvent } from 'react'
import { Button } from '@/components/ui/button'
import { Field, InputError } from '@/components/ui/input'
import { attempt, factorNames, refresh, type Errors } from '@/keyring/requests'
import { formatDate } from '@/lib/utils'

export interface ManagedAuthenticator extends Authenticator {
  isDefault: boolean
  /** Whether the freeze holds it just now: it can't be removed or renamed until it lifts. */
  frozen: boolean
}

/** The user's sign-in methods, each with renaming, making it the default and removing it. */
export default function SignInMethods({ authenticators }: { authenticators: ManagedAuthenticator[] }) {
  if (authenticators.length === 0) {
    return <p className="text-sm text-muted">You sign in with your password alone.</p>
  }

  return (
    <ul className="divide-y rounded-md border bg-card">
      {authenticators.map(authenticator => (
        <Method key={authenticator.id} authenticator={authenticator} />
      ))}
    </ul>
  )
}

function Method({ authenticator }: { authenticator: ManagedAuthenticator }) {
  const [renaming, setRenaming] = useState(false)
  const [removing, setRemoving] = useState(false)
  const [name, setName] = useState(authenticator.name)
  const [password, setPassword] = useState('')
  const [errors, setErrors] = useState<Errors>({})
  const [busy, setBusy] = useState(false)
  const id = authenticator.id!
  const recovery = authenticator.factor === 'recovery'

  async function run(request: () => Promise<unknown>, done: () => void) {
    setBusy(true)
    const { result, errors } = await attempt(request)
    setBusy(false)
    setErrors(errors ?? {})

    if (result !== undefined) {
      done()
      refresh(['methods'])
    }
  }

  function rename(event: FormEvent) {
    event.preventDefault()
    void run(() => renameAuthenticator(id, name), () => setRenaming(false))
  }

  function remove(event: FormEvent) {
    event.preventDefault()
    // Removing the last second factor also takes the password; Keyring
    // says so on `password` when it does.
    void run(() => removeAuthenticator(id, password || undefined), () => setRemoving(false))
  }

  return (
    <li className="space-y-3 p-4">
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-1">
          <p className="font-medium">
            {authenticator.name}
            {authenticator.isDefault && <span className="ml-2 rounded bg-background px-1.5 py-0.5 text-xs text-muted">Default</span>}
          </p>
          <p className="text-xs text-muted">
            {factorNames[authenticator.factor] ?? authenticator.factor}
            {recovery && ` · ${authenticator.remaining} left`}
            {authenticator.hint && ` · ${authenticator.hint}`}
            {` · added ${formatDate(authenticator.createdAt)} · last used ${formatDate(authenticator.lastUsedAt)}`}
          </p>
          {recovery && authenticator.replace && (
            <p className="mt-1 text-xs text-danger">You've used a recovery code. Make a new set below.</p>
          )}
        </div>

        <div className="flex gap-2">
          {/* Recovery codes and identity providers are never the default,
              and emailed codes aren't asked for beside a second factor, so
              making them the default changes nothing. */}
          {!recovery && !authenticator.isDefault && authenticator.factor !== 'sso' && authenticator.factor !== 'email-code' && (
            <Button variant="ghost" disabled={busy} onClick={() => void run(() => makeDefault(id), () => {})}>Make default</Button>
          )}
          {!recovery && (
            <Button variant="ghost" disabled={busy || authenticator.frozen} onClick={() => setRenaming(!renaming)}>Rename</Button>
          )}
          <Button variant="ghost" className="text-danger" disabled={busy || authenticator.frozen} onClick={() => setRemoving(!removing)}>Remove</Button>
        </div>
      </div>

      {renaming && (
        <form onSubmit={rename} className="flex items-end gap-2">
          <div className="flex-1">
            <Field id={`name-${id}`} label="Name" required maxLength={64} value={name} onChange={e => setName(e.target.value)} error={errors.name} />
          </div>
          <Button type="submit" disabled={busy}>Save</Button>
        </form>
      )}

      {removing && (
        <form onSubmit={remove} className="grid gap-3">
          <Field id={`password-${id}`} label="Your password (needed for your last second factor)" type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} error={errors.password} />
          <Button type="submit" variant="danger" className="justify-self-start" disabled={busy}>Remove {authenticator.name}</Button>
        </form>
      )}

      <InputError message={errors.authenticator ?? errors.default ?? (errors.name || errors.password ? null : errors.message)} />
    </li>
  )
}
