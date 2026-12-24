import { router } from '@inertiajs/react'
import { KeyringRequestError, errorMessage, frozenChanges, isAbort, type FrozenChanges } from '@keyringjs/keyring/react'
import { KeyRound, LinkHorizontal, LockKeyhole, Mail, ShieldCheck, Smartphone, Usb, type LucideIcon } from 'lucide-react'

/** What went wrong, by field, with `message` for the rest. */
export type Errors = Record<string, string>

/**
 * Runs one of `@keyringjs/keyring`'s JSON requests for a settings page.
 * A `423` means the page needs a fresh verification: the browser goes to
 * the confirm page, and comes back here once it's done. Anything else
 * that fails is returned as errors by field, and a closed passkey prompt
 * as nothing at all.
 */
export async function attempt<T>(request: () => Promise<T>): Promise<{ result?: T, errors?: Errors, frozen?: FrozenChanges }> {
  try {
    return { result: await request() }
  } catch (error) {
    // A `403` `enroll-first` means the account has to add a second factor
    // before it goes on (`RequireEnrollment`): the page that does that.
    const elsewhere = error instanceof KeyringRequestError
      && (error.status === 423 || (error.status === 403 && error.data?.status === 'enroll-first'))

    if (error instanceof KeyringRequestError && elsewhere && typeof error.data?.redirect === 'string') {
      router.visit(error.data.redirect)
      return {}
    }

    if (isAbort(error)) {
      return {}
    }

    if (error instanceof KeyringRequestError) {
      const errors: Errors = { message: error.message }

      for (const [field, messages] of Object.entries(error.errors ?? {})) {
        errors[field] = Array.isArray(messages) ? String(messages[0]) : String(messages)
      }

      return { errors, frozen: frozenChanges(error) ?? undefined }
    }

    return { errors: { message: errorMessage(error) } }
  }
}

/** Loads the page's props again, after a change made with a JSON request. */
export function refresh(only: string[]) {
  router.reload({ only })
}

/** A factor as the settings pages name it. */
export const factorNames: Record<string, string> = {
  passkey: 'Passkey',
  'security-key': 'Security key',
  totp: 'Authenticator app',
  'email-code': 'Emailed codes',
  recovery: 'Recovery codes',
  sso: 'Linked account',
}

/** A factor's icon on the settings pages and the challenge page's alternatives. */
export function factorIcon(factor: string): LucideIcon {
  return factorIcons[factor] ?? ShieldCheck
}

const factorIcons: Record<string, LucideIcon> = {
  passkey: KeyRound,
  'security-key': Usb,
  totp: Smartphone,
  'email-code': Mail,
  recovery: LockKeyhole,
  sso: LinkHorizontal,
}
