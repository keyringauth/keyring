import { makeDefault, removeAuthenticator, renameAuthenticator, type Authenticator, type FrozenChanges } from '@keyringjs/keyring/react'
import { Pencil, ShieldCheck, Trash } from 'lucide-react'
import { usePage } from '@inertiajs/react'
import { useState, type FormEvent } from 'react'
import FreezeProof from '@/components/freeze-proof'
import InputError from '@/components/input-error'
import PasswordInput from '@/components/password-input'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Spinner } from '@/components/ui/spinner'
import { attempt, factorIcon, factorNames, refresh, type Errors } from '@/keyring/requests'
import { formatDate } from '@/lib/utils'

export interface ManagedAuthenticator extends Authenticator {
  provider?: string | null
  email?: string | null
  isDefault: boolean
  /** Whether the freeze holds it just now: changing it takes an established key until the freeze lifts. */
  frozen: boolean
}

/** The user's sign-in methods, each with renaming, making it the default and removing it. */
export default function SignInMethods({ authenticators }: { authenticators: ManagedAuthenticator[] }) {
  return (
    <div className="overflow-hidden rounded-lg border border-border">
      {authenticators.length > 0
        ? authenticators.map(authenticator => <Method key={authenticator.id} authenticator={authenticator} authenticators={authenticators} />)
        : <EmptyState />}
    </div>
  )
}

function EmptyState() {
  const { passwords } = usePage().props

  return (
    <div className="p-8 text-center">
      <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-muted">
        <ShieldCheck className="h-7 w-7 text-muted-foreground" />
      </div>
      <p className="font-medium">No sign-in methods yet</p>
      <p className="mt-1 text-sm text-muted-foreground">{passwords ? 'You sign in with your password alone' : 'You sign in with a code emailed to you'}</p>
    </div>
  )
}

function Method({ authenticator, authenticators }: { authenticator: ManagedAuthenticator, authenticators: ManagedAuthenticator[] }) {
  const [dialog, setDialog] = useState<'rename' | 'remove' | null>(null)
  const [name, setName] = useState(authenticator.name)
  const { passwords } = usePage().props
  const [password, setPassword] = useState('')
  const [errors, setErrors] = useState<Errors>({})
  const [frozen, setFrozen] = useState<FrozenChanges | null>(null)
  const [busy, setBusy] = useState(false)
  const id = authenticator.id!
  const recovery = authenticator.factor === 'recovery'
  const Icon = factorIcon(authenticator.factor)

  async function run(request: () => Promise<unknown>, done: () => void) {
    setBusy(true)
    const { result, errors, frozen: nextFrozen } = await attempt(request)
    setBusy(false)
    setErrors(errors ?? {})

    if (nextFrozen) {
      setFrozen(nextFrozen)
    } else if (!errors?.proof) {
      setFrozen(null)
    }

    if (result !== undefined) {
      done()
      refresh(['methods'])
    }
  }

  function open(which: 'rename' | 'remove' | null) {
    setErrors({})
    setFrozen(null)
    setPassword('')
    setName(authenticator.name)
    setDialog(which)
  }

  function rename(event: FormEvent) {
    event.preventDefault()
    void run(() => renameAuthenticator(id, name), () => setDialog(null))
  }

  function remove(event: FormEvent) {
    event.preventDefault()
    // Removing the last second factor also takes the password; Keyring
    // says so on `password` when it does.
    void run(() => removeAuthenticator(id, password || undefined), () => setDialog(null))
  }

  // What went wrong that isn't about a field the open dialog shows.
  const general = errors.authenticator ?? errors.default ?? (errors.name || errors.password || (frozen && errors.proof) ? null : errors.message)

  return (
    <div className="space-y-2 border-b p-4 last:border-b-0">
      <div className="flex items-center justify-between gap-4">
        <div className="flex min-w-0 items-center gap-4">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-muted">
            <Icon className="h-5 w-5 text-muted-foreground" />
          </div>
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <p className="font-medium tracking-tight">{authenticator.name}</p>
              {authenticator.name !== factorNames[authenticator.factor] && (
                <span className="inline-flex items-center gap-1 rounded-md bg-muted px-2 py-0.5 text-[11px] font-medium tracking-wide text-muted-foreground uppercase ring-1 ring-border ring-inset">
                  {factorNames[authenticator.factor] ?? authenticator.factor}
                </span>
              )}
              {authenticator.isDefault && <Badge variant="secondary">Default</Badge>}
              {authenticator.frozen && <Badge variant="outline">Frozen</Badge>}
            </div>
            <p className="text-sm text-muted-foreground">
              {recovery && `${authenticator.remaining} left / `}
              {authenticator.hint && `${authenticator.hint} / `}
              {authenticator.email && !authenticator.name.includes(authenticator.email) && `${authenticator.email} / `}
              Added {formatDate(authenticator.createdAt)}
              <span className="mx-1 text-muted-foreground/50">/</span>
              Last used {formatDate(authenticator.lastUsedAt)}
            </p>
            {recovery && authenticator.replace && (
              <p className="text-sm text-red-600 dark:text-red-400">You've used a recovery code. Make a new set below.</p>
            )}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          {/* Recovery codes and identity providers are never the default,
              and emailed codes aren't asked for beside a second factor, so
              making them the default changes nothing. */}
          {!recovery && !authenticator.isDefault && authenticator.factor !== 'sso' && authenticator.factor !== 'email-code' && (
            <Button variant="ghost" size="sm" disabled={busy} onClick={() => void run(() => makeDefault(id), () => {})}>
              Make default
            </Button>
          )}
          {!recovery && (
            <Button variant="ghost" size="sm" disabled={busy} onClick={() => open('rename')}>
              <Pencil className="h-4 w-4" />
              <span className="sr-only">Rename {authenticator.name}</span>
            </Button>
          )}
          <Button
            variant="ghost"
            size="sm"
            className="text-destructive hover:bg-destructive/10 hover:text-destructive"
            disabled={busy}
            onClick={() => open('remove')}
          >
            <Trash className="h-4 w-4" />
            <span className="sr-only">Remove {authenticator.name}</span>
          </Button>
        </div>
      </div>

      {dialog === null && <InputError message={general} />}

      <Dialog open={dialog === 'rename'} onOpenChange={isOpen => !isOpen && open(null)}>
        <DialogContent>
          <form onSubmit={rename} className="space-y-6">
            <div className="space-y-2">
              <DialogTitle>Rename {authenticator.name}</DialogTitle>
              <DialogDescription>Pick a name that tells it apart from your other sign-in methods.</DialogDescription>
            </div>
            <div className="grid gap-2">
              <Label htmlFor={`name-${id}`}>Name</Label>
              <Input id={`name-${id}`} required maxLength={64} autoFocus value={name} onChange={e => setName(e.target.value)} />
              <InputError message={errors.name} />
            </div>
            <InputError message={general} />
            <DialogFooter className="gap-2">
              <DialogClose asChild>
                <Button type="button" variant="secondary">Cancel</Button>
              </DialogClose>
              <Button type="submit" disabled={busy}>
                {busy && <Spinner />}
                Save
              </Button>
            </DialogFooter>
          </form>
          {frozen && frozen.skip.length > 0 && (
            <FreezeProof
              frozen={frozen}
              change={{ action: 'rename', target: id, name }}
              authenticators={authenticators}
              error={errors.proof}
              busy={busy}
              disabled={!name.trim()}
              onProve={proof => run(() => renameAuthenticator(id, name, { proof }), () => open(null))}
            />
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={dialog === 'remove'} onOpenChange={isOpen => !isOpen && open(null)}>
        <DialogContent>
          <form onSubmit={remove} className="space-y-6">
            <div className="space-y-2">
              <DialogTitle>Remove {authenticator.name}</DialogTitle>
              <DialogDescription>
                You will no longer be able to use it to sign in.{passwords && ' Removing your last second factor takes your password too.'}
              </DialogDescription>
            </div>
            {/* Without passwords, Keyring never asks for one to remove a sign-in method. */}
            {passwords && (
              <div className="grid gap-2">
                <Label htmlFor={`password-${id}`}>Your password</Label>
                <PasswordInput
                  id={`password-${id}`}
                  autoComplete="current-password"
                  placeholder="Only needed for your last second factor"
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                />
                <InputError message={errors.password} />
              </div>
            )}
            <InputError message={general} />
            <DialogFooter className="gap-2">
              <DialogClose asChild>
                <Button type="button" variant="secondary">Cancel</Button>
              </DialogClose>
              <Button type="submit" variant="destructive" disabled={busy}>
                {busy && <Spinner />}
                Remove
              </Button>
            </DialogFooter>
          </form>
          {frozen && frozen.skip.length > 0 && (
            <FreezeProof
              frozen={frozen}
              change={{ action: 'remove', target: id }}
              authenticators={authenticators}
              error={errors.proof}
              busy={busy}
              onProve={proof => run(() => removeAuthenticator(id, password || undefined, { proof }), () => open(null))}
            />
          )}
        </DialogContent>
      </Dialog>
    </div>
  )
}
