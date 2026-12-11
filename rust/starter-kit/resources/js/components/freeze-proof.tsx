import { proveWithKey, type FreezeProof as FreezeProofValue, type FrozenChanges, type ProvableChange } from '@keyringjs/keyring/react'
import { useEffect, useRef, useState } from 'react'
import CodeInput, { TOTP_LENGTH } from '@/components/code-input'
import InputError from '@/components/input-error'
import type { ManagedAuthenticator } from '@/components/sign-in-methods'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Spinner } from '@/components/ui/spinner'
import { attempt, factorIcon, factorNames } from '@/keyring/requests'
import { formatDate } from '@/lib/utils'

interface Props {
  /** The freeze returned by Keyring on a 422, with the factors that can skip it. */
  frozen: FrozenChanges
  /** The change being proved: evaluated when the user clicks, so a rename uses the current name. */
  change: ProvableChange
  /** The user's sign-in methods, to pick an authenticator app when `totp` can skip and there's more than one. */
  authenticators?: ManagedAuthenticator[]
  /** Server error on `proof` from a failed attempt. */
  error?: string
  /** Whether the parent action is already in flight. */
  busy: boolean
  /** Extra disable condition (such as an empty name during a rename). */
  disabled?: boolean
  /** Called with the proof to send the change again. */
  onProve: (proof: FreezeProofValue) => Promise<void> | void
}

/**
 * Lets the owner confirm one change while the account's sign-in methods are
 * frozen, by proving an established passkey or security key from before this
 * session signed in (or an authenticator app when `skip_with_totp` is on).
 */
export default function FreezeProof({ frozen, change, authenticators = [], error, busy, disabled = false, onProve }: Props) {
  const [proving, setProving] = useState<string | null>(null)
  const [localError, setLocalError] = useState<string | null>(null)
  const [code, setCode] = useState('')
  const totpApps = authenticators.filter(a => a.factor === 'totp' && a.id)
  const [selectedTotp, setSelectedTotp] = useState(() => totpApps[0]?.id ?? '')
  const mounted = useRef(true)
  const abort = useRef<AbortController | null>(null)

  useEffect(() => {
    mounted.current = true

    return () => {
      mounted.current = false
      abort.current?.abort()
    }
  }, [])

  useEffect(() => {
    if (totpApps.length > 0 && !totpApps.some(app => app.id === selectedTotp)) {
      setSelectedTotp(totpApps[0].id!)
    }
  }, [totpApps, selectedTotp])

  const keyFactors = frozen.skip.filter(factor => factor !== 'totp')
  const allowsTotp = frozen.skip.includes('totp')

  if (keyFactors.length === 0 && !allowsTotp) {
    return null
  }

  async function proveKey(factor: string) {
    if (busy || disabled || proving !== null) {
      return
    }
    abort.current?.abort()
    const controller = (abort.current = new AbortController())
    setProving(factor)
    setLocalError(null)
    const { result: proof, errors } = await attempt(() => proveWithKey(factor, change, { signal: controller.signal }))
    if (!mounted.current) {
      return
    }
    setProving(null)

    if (errors) {
      setLocalError(errors.proof ?? errors.message ?? null)
      return
    }

    if (proof) {
      await onProve(proof)
    }
  }

  async function proveTotp() {
    const cleaned = code.replace(/\s+/g, '')
    if (busy || disabled || proving !== null || cleaned.length < TOTP_LENGTH) {
      return
    }
    setLocalError(null)
    setCode('')
    await onProve({
      factor: 'totp',
      code: cleaned,
      ...(totpApps.length > 1 && selectedTotp ? { authenticator: selectedTotp } : {}),
    })
  }

  return (
    <div className="space-y-4 rounded-lg border border-border bg-muted/40 p-4">
      <div className="space-y-1">
        <p className="text-sm font-medium">Confirm with an established sign-in method</p>
        <p className="text-sm text-muted-foreground">
          Prove a sign-in method you had before signing in to make this change now, instead of waiting until {formatDate(frozen.until)}.
        </p>
      </div>

      {keyFactors.length > 0 && (
        <div className="grid gap-2">
          {keyFactors.map((factor) => {
            const Icon = factorIcon(factor)
            const active = proving === factor

            return (
              <Button
                key={factor}
                type="button"
                variant="outline"
                className="w-full"
                disabled={busy || disabled || proving !== null}
                onClick={() => void proveKey(factor)}
              >
                {active ? <Spinner /> : <Icon className="h-4 w-4" />}
                Confirm with your {(factorNames[factor] ?? factor).toLowerCase()}
              </Button>
            )
          })}
        </div>
      )}

      {allowsTotp && (
        <div
          className="space-y-3"
          onKeyDown={(event) => {
            if (event.key === 'Enter') {
              event.preventDefault()
              void proveTotp()
            }
          }}
        >
          {totpApps.length > 1 && (
            <div className="grid gap-1.5">
              <Label htmlFor="freeze-totp-app">Authenticator app</Label>
              <select
                id="freeze-totp-app"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                value={selectedTotp}
                disabled={busy || proving !== null}
                onChange={e => setSelectedTotp(e.target.value)}
              >
                {totpApps.map(app => (
                  <option key={app.id} value={app.id!}>{app.name}</option>
                ))}
              </select>
            </div>
          )}

          <div className="flex flex-col items-center space-y-2">
            <CodeInput
              id="freeze-totp-code"
              length={TOTP_LENGTH}
              value={code}
              onChange={setCode}
              disabled={busy || proving !== null}
              aria-label="Authenticator app code to confirm frozen change"
            />
          </div>

          <Button
            type="button"
            variant="outline"
            className="w-full"
            disabled={busy || disabled || proving !== null || code.replace(/\s+/g, '').length < TOTP_LENGTH}
            onClick={() => void proveTotp()}
          >
            {busy && <Spinner />}
            Confirm with authenticator app
          </Button>
        </div>
      )}

      <InputError message={localError ?? error} />
    </div>
  )
}
