import { beginEnrollment, confirmEnrollment, isWebAuthn, linkProvider, type Authenticator, type FreezeProof as FreezeProofValue, type FrozenChanges } from '@keyringjs/keyring/react'
import { Check, Copy, Plus, ScanLine, type LucideIcon } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import CodeInput, { TOTP_LENGTH } from '@/components/code-input'
import FreezeProof from '@/components/freeze-proof'
import InputError from '@/components/input-error'
import PasswordInput from '@/components/password-input'
import RecoveryCodeList from '@/components/recovery-codes'
import type { ManagedAuthenticator } from '@/components/sign-in-methods'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Spinner } from '@/components/ui/spinner'
import { useClipboard } from '@/hooks/use-clipboard'
import { attempt, factorIcon, factorNames, refresh, type Errors } from '@/keyring/requests'

/** What adding one gives back: recovery codes made with it, and the page to carry on to. */
export interface Added {
  authenticator?: Authenticator
  recoveryCodes?: string[]
  continue?: string
}

/** A configured identity provider that can be linked from security settings. */
export interface LinkableProvider {
  name: string
  label: string
}

const descriptions: Record<string, string> = {
  passkey: 'Sign in with your fingerprint, face or screen lock, without a password.',
  'security-key': 'A key you plug in or tap, as a second step.',
  totp: 'A code from an app such as 1Password or Google Authenticator, as a second step.',
  'email-code': "A code emailed to you. It isn't a second factor: sign-in only asks for it while you have no passkey or authenticator app.",
  recovery: 'Codes to get back in if you lose your other methods.',
}

function title(factor: string): string {
  return factor === 'recovery' ? 'New recovery codes' : `Add ${(factorNames[factor] ?? factor).toLowerCase()}`
}

/**
 * Adding a sign-in method, through Keyring's enrollment routes, in a dialog
 * as the Laravel starter kit's two-factor setup: one step for a passkey or
 * a security key, two for an authenticator app or emailed codes (scan,
 * then type a code), and recovery codes shown before they're saved.
 * Configured identity providers are linked with `linkProvider()`, asking
 * for the password first when `passwordToAdd` includes `sso`.
 */
export default function AddSignInMethod({
  enrollable,
  passwordToAdd,
  providers = [],
  authenticators = [],
  onAdded,
}: {
  enrollable: string[]
  passwordToAdd: string[]
  providers?: LinkableProvider[]
  authenticators?: ManagedAuthenticator[]
  onAdded: (added: Added) => void
}) {
  const [factor, setFactor] = useState<string | null>(null)
  const [providerToLink, setProviderToLink] = useState<{ provider: LinkableProvider, passwordError?: string } | null>(null)
  const [linking, setLinking] = useState<string | null>(null)
  const [linkError, setLinkError] = useState<string | null>(null)
  // New recovery codes are on screen, so the dialog stays until they're confirmed or cancelled.
  const [locked, setLocked] = useState(false)
  const mounted = useRef(true)

  useEffect(() => {
    mounted.current = true

    return () => {
      mounted.current = false
    }
  }, [])

  const factors = enrollable.filter(key => key !== 'sso')
  const linkableProviders = enrollable.includes('sso') ? providers : []
  const SsoIcon = factorIcon('sso')

  async function startLink(provider: LinkableProvider) {
    if (linking !== null) {
      return
    }
    setLinkError(null)
    if (passwordToAdd.includes('sso')) {
      setProviderToLink({ provider })
      return
    }

    setLinking(provider.name)
    const { errors } = await attempt(() => linkProvider(provider.name))
    if (!mounted.current) {
      return
    }
    setLinking(null)

    if (errors?.password) {
      setProviderToLink({ provider, passwordError: errors.password })
      return
    }

    if (errors) {
      setLinkError(errors.provider ?? errors.message ?? null)
    }
  }

  return (
    <>
      {factors.length === 0 && linkableProviders.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nothing else to add.</p>
      ) : (
        <div className="space-y-3">
          <div className="overflow-hidden rounded-lg border border-border">
            {factors.map((key) => {
              const Icon = factorIcon(key)

              return (
                <div key={key} className="flex items-center justify-between gap-4 border-b p-4 last:border-b-0">
                  <div className="flex min-w-0 items-center gap-4">
                    <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-muted">
                      <Icon className="h-5 w-5 text-muted-foreground" />
                    </div>
                    <div className="min-w-0 space-y-1">
                      <p className="font-medium tracking-tight">{factorNames[key] ?? key}</p>
                      <p className="text-sm text-muted-foreground">{descriptions[key]}</p>
                    </div>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    aria-label={key === 'recovery' ? undefined : `Add ${(factorNames[key] ?? key).toLowerCase()}`}
                    onClick={() => {
                      setLocked(false)
                      setFactor(key)
                    }}
                  >
                    <Plus />
                    {key === 'recovery' ? 'New codes' : 'Add'}
                  </Button>
                </div>
              )
            })}
            {linkableProviders.map((provider) => {
              const active = linking === provider.name

              return (
                <div key={`sso:${provider.name}`} className="flex items-center justify-between gap-4 border-b p-4 last:border-b-0">
                  <div className="flex min-w-0 items-center gap-4">
                    <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-muted">
                      <SsoIcon className="h-5 w-5 text-muted-foreground" />
                    </div>
                    <div className="min-w-0 space-y-1">
                      <p className="font-medium tracking-tight">{provider.label}</p>
                      <p className="text-sm text-muted-foreground">Sign in with your {provider.label} account.</p>
                    </div>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={linking !== null}
                    aria-label={`Link ${provider.label}`}
                    onClick={() => void startLink(provider)}
                  >
                    {active ? <Spinner /> : <Plus />}
                    Link
                  </Button>
                </div>
              )
            })}
          </div>
          <InputError message={linkError} />
        </div>
      )}

      <Dialog open={factor !== null} onOpenChange={isOpen => !isOpen && !locked && setFactor(null)}>
        <DialogContent
          className="sm:max-w-md"
          showCloseButton={!locked}
          onInteractOutside={event => locked && event.preventDefault()}
          onEscapeKeyDown={event => locked && event.preventDefault()}
        >
          {factor && (
            <Enroll
              key={factor}
              factor={factor}
              needsPassword={passwordToAdd.includes(factor)}
              authenticators={authenticators}
              onLock={setLocked}
              onCancel={() => {
                setLocked(false)
                setFactor(null)
              }}
              onDone={(added) => {
                setLocked(false)
                setFactor(null)
                onAdded(added)
                refresh(['methods'])
              }}
            />
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={providerToLink !== null} onOpenChange={isOpen => !isOpen && setProviderToLink(null)}>
        <DialogContent className="sm:max-w-md">
          {providerToLink && (
            <LinkProviderPassword
              key={providerToLink.provider.name}
              provider={providerToLink.provider}
              initialPasswordError={providerToLink.passwordError}
            />
          )}
        </DialogContent>
      </Dialog>
    </>
  )
}

/** The dialog's icon, as the Laravel starter kit's two-factor setup has it. */
function DialogIcon({ icon: Icon }: { icon: LucideIcon }) {
  return (
    <div className="mb-3 rounded-full border border-border bg-card p-0.5 shadow-sm">
      <div className="relative overflow-hidden rounded-full border border-border bg-muted p-2.5">
        <div className="absolute inset-0 grid grid-cols-5 opacity-50">
          {Array.from({ length: 5 }, (_, i) => <div key={`col-${i + 1}`} className="border-r border-border last:border-r-0" />)}
        </div>
        <div className="absolute inset-0 grid grid-rows-5 opacity-50">
          {Array.from({ length: 5 }, (_, i) => <div key={`row-${i + 1}`} className="border-b border-border last:border-b-0" />)}
        </div>
        <Icon className="relative z-20 size-6 text-foreground" />
      </div>
    </div>
  )
}

function Header({ icon, title, description }: { icon: LucideIcon, title: string, description: string }) {
  return (
    <DialogHeader className="flex items-center justify-center">
      <DialogIcon icon={icon} />
      <DialogTitle>{title}</DialogTitle>
      <DialogDescription className="text-center">{description}</DialogDescription>
    </DialogHeader>
  )
}

/** Password confirmation before leaving for an identity provider, when the account has no established second factor yet. */
function LinkProviderPassword({ provider, initialPasswordError }: { provider: LinkableProvider, initialPasswordError?: string }) {
  const [password, setPassword] = useState('')
  const [errors, setErrors] = useState<Errors>(() => (initialPasswordError ? { password: initialPasswordError } : {} as Errors))
  const [busy, setBusy] = useState(false)
  const mounted = useRef(true)

  useEffect(() => {
    mounted.current = true

    return () => {
      mounted.current = false
    }
  }, [])

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (busy) {
      return
    }
    setBusy(true)
    const { errors } = await attempt(() => linkProvider(provider.name, { password }))
    if (!mounted.current) {
      return
    }
    setBusy(false)
    setErrors(errors ?? {})
  }

  return (
    <>
      <Header
        icon={factorIcon('sso')}
        title={`Link ${provider.label}`}
        description={`Confirm your password to link your ${provider.label} account.`}
      />

      <form onSubmit={submit} className="space-y-6">
        <div className="grid gap-2">
          <Label htmlFor="sso-link-password">Your current password</Label>
          <PasswordInput
            id="sso-link-password"
            required
            autoFocus
            autoComplete="current-password"
            placeholder="Password"
            value={password}
            onChange={e => setPassword(e.target.value)}
          />
          <InputError message={errors.password} />
        </div>
        <InputError message={errors.provider ?? (errors.password ? null : errors.message)} />
        <Button type="submit" className="w-full" disabled={busy}>
          {busy && <Spinner />}
          Continue to {provider.label}
        </Button>
      </form>
    </>
  )
}

function Enroll({
  factor,
  needsPassword,
  authenticators,
  onLock,
  onCancel,
  onDone,
}: {
  factor: string
  needsPassword: boolean
  authenticators: ManagedAuthenticator[]
  onLock: (locked: boolean) => void
  onCancel: () => void
  onDone: (added: Added) => void
}) {
  const [password, setPassword] = useState('')
  const [name, setName] = useState('')
  const [code, setCode] = useState('')
  const [enrollment, setEnrollment] = useState<Record<string, any> | null>(null)
  // An authenticator app's QR code first, then its code.
  const [scanned, setScanned] = useState(false)
  const [errors, setErrors] = useState<Errors>({})
  const [frozen, setFrozen] = useState<FrozenChanges | null>(null)
  const [busy, setBusy] = useState(false)
  const named = factor !== 'recovery'
  // Beginning can finish after the dialog has closed, and must not lock the next one.
  const mounted = useRef(true)
  const abort = useRef<AbortController | null>(null)

  useEffect(() => {
    mounted.current = true

    return () => {
      mounted.current = false
      abort.current?.abort()
    }
  }, [])

  async function start(proof?: FreezeProofValue) {
    if (busy) {
      return
    }
    abort.current?.abort()
    const controller = (abort.current = new AbortController())
    setBusy(true)
    const { result, errors, frozen: nextFrozen } = await attempt(() => beginEnrollment(factor, {
      ...(password && { password }),
      ...(name && { name }),
      ...(proof && { proof }),
    }, { signal: controller.signal }))
    if (!mounted.current) {
      return
    }
    setErrors(errors ?? {})

    if (nextFrozen) {
      setFrozen(nextFrozen)
    } else if (!errors?.proof) {
      setFrozen(null)
    }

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
      // Until the new recovery codes are confirmed they don't replace the old ones.
      onLock(factor === 'recovery')
    }

    if (mounted.current) {
      setBusy(false)
    }
  }

  function begin(event: FormEvent) {
    event.preventDefault()
    void start()
  }

  async function confirm(started: Record<string, any>) {
    abort.current?.abort()
    const controller = (abort.current = new AbortController())
    setBusy(true)
    const { result, errors, frozen: nextFrozen } = await attempt(() => confirmEnrollment(factor, started, {
      // Emailed codes come as "2124 0585", and are pasted that way.
      ...(code && { code: code.replace(/\s+/g, '') }),
      ...(named && name && { name }),
    }, { signal: controller.signal }))
    if (!mounted.current) {
      return
    }
    setBusy(false)
    setErrors(errors ?? {})

    // A confirm never takes a proof: if the account froze since beginning,
    // go back to step 1 with the freeze proof offered.
    if (nextFrozen) {
      setEnrollment(null)
      onLock(false)
      setFrozen(nextFrozen)
      return
    }

    if (result) {
      // New recovery codes were shown before they were confirmed, so only
      // the ones another factor came with are shown now.
      onDone(result)
    }
  }

  function submitCode(event: FormEvent) {
    event.preventDefault()
    if (busy) {
      return
    }
    void confirm(enrollment!)
  }

  if (enrollment === null) {
    return (
      <>
        <Header icon={factorIcon(factor)} title={title(factor)} description={descriptions[factor] ?? 'Add another way to sign in.'} />

        <form onSubmit={begin} className="space-y-6">
          {named && (
            <div className="grid gap-2">
              <Label htmlFor="method-name">Name (optional)</Label>
              <Input id="method-name" maxLength={64} autoFocus placeholder={factorNames[factor]} value={name} onChange={e => setName(e.target.value)} />
              <InputError message={errors.name} />
            </div>
          )}
          {needsPassword && (
            <div className="grid gap-2">
              <Label htmlFor="method-password">Your current password</Label>
              <PasswordInput
                id="method-password"
                required
                autoFocus={!named}
                autoComplete="current-password"
                placeholder="Password"
                value={password}
                onChange={e => setPassword(e.target.value)}
              />
              <InputError message={errors.password} />
            </div>
          )}
          <InputError message={errors.credential ?? errors.authenticator ?? errors.code ?? (errors.password || errors.name || (frozen && errors.proof) ? null : errors.message)} />
          <Button type="submit" className="w-full" disabled={busy}>
            {busy && <Spinner />}
            {factor === 'recovery' ? 'Make new codes' : 'Continue'}
          </Button>
        </form>

        {frozen && frozen.skip.length > 0 && (
          <FreezeProof
            frozen={frozen}
            change={{ action: 'replace', target: factor }}
            authenticators={authenticators}
            error={errors.proof}
            busy={busy}
            onProve={proof => start(proof)}
          />
        )}
      </>
    )
  }

  if (factor === 'recovery') {
    return (
      <>
        <Header icon={factorIcon(factor)} title="Save your recovery codes" description="Save these somewhere safe. Each one works once." />

        <div className="space-y-6">
          <RecoveryCodeList codes={enrollment.codes ?? []} />
          <p className="text-center text-sm text-muted-foreground">Your old codes keep working, and these don't replace them, until you click "I've saved them".</p>
          <InputError message={errors.authenticator ?? errors.message} />
          <div className="flex w-full space-x-5">
            <Button type="button" variant="outline" className="flex-1" disabled={busy} onClick={onCancel}>
              Cancel
            </Button>
            <Button className="flex-1" disabled={busy} onClick={() => void confirm(enrollment)}>
              {busy && <Spinner />}
              I've saved them
            </Button>
          </div>
        </div>
      </>
    )
  }

  if (enrollment.qr && !scanned) {
    return (
      <>
        <Header icon={ScanLine} title="Set up your authenticator app" description="Scan the QR code or enter the setup key in your authenticator app" />
        <ScanStep qr={enrollment.qr} secret={enrollment.secret} onNext={() => setScanned(true)} />
      </>
    )
  }

  const length = enrollment.qr ? TOTP_LENGTH : Number(enrollment.length) || 0

  return (
    <>
      <Header
        icon={enrollment.qr ? ScanLine : factorIcon(factor)}
        title={enrollment.qr ? 'Verify authentication code' : 'Check your email'}
        description={enrollment.qr ? `Enter the ${TOTP_LENGTH}-digit code from your authenticator app` : "We've emailed you a code. Type it here."}
      />

      <form onSubmit={submitCode} className="space-y-6">
        <div className="flex w-full flex-col items-center space-y-3 py-2">
          {length ? (
            <CodeInput id="method-code" length={length} value={code} onChange={setCode} disabled={busy} autoFocus aria-label={enrollment.qr ? 'Authenticator app code' : 'Emailed code'} />
          ) : (
            <Input id="method-code" required autoFocus autoComplete="one-time-code" inputMode="numeric" placeholder="Code" value={code} onChange={e => setCode(e.target.value)} />
          )}
          <InputError message={errors.code} />
        </div>
        <InputError message={errors.authenticator ?? errors.password ?? (errors.code ? null : errors.message)} />
        <div className="flex w-full space-x-5">
          {enrollment.qr && (
            <Button type="button" variant="outline" className="flex-1" disabled={busy} onClick={() => setScanned(false)}>
              Back
            </Button>
          )}
          <Button type="submit" className="flex-1" disabled={busy || (length > 0 && code.length < length)}>
            {busy && <Spinner />}
            Confirm
          </Button>
        </div>
      </form>
    </>
  )
}

/** An authenticator app's QR code, an SVG Keyring made on the server, and its key to type instead. */
function ScanStep({ qr, secret, onNext }: { qr: string, secret: string, onNext: () => void }) {
  const [copied, copy] = useClipboard()
  const Icon = copied === secret ? Check : Copy

  return (
    <div className="flex flex-col items-center space-y-5">
      <div className="mx-auto flex max-w-md overflow-hidden">
        <div className="mx-auto aspect-square w-64 rounded-lg border border-border">
          <div className="z-10 flex h-full w-full items-center justify-center p-5">
            <div
              className="aspect-square w-full rounded-lg bg-white p-2 [&_svg]:size-full"
              dangerouslySetInnerHTML={{ __html: qr }}
            />
          </div>
        </div>
      </div>

      <Button className="w-full" onClick={onNext}>Continue</Button>

      <div className="relative flex w-full items-center justify-center">
        <div className="absolute inset-0 top-1/2 h-px w-full bg-border" />
        <span className="relative bg-background px-2 py-1 text-sm text-muted-foreground">or, enter the code manually</span>
      </div>

      <div className="flex w-full items-stretch overflow-hidden rounded-xl border border-border">
        <input type="text" readOnly value={secret} aria-label="Setup key" className="h-full w-full bg-background p-3 font-mono text-sm text-foreground outline-none" />
        <button type="button" onClick={() => void copy(secret)} className="border-l border-border px-3 hover:bg-muted" aria-label="Copy the setup key">
          <Icon className="w-4" />
        </button>
      </div>
    </div>
  )
}
