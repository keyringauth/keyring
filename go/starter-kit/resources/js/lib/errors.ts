import { usePage } from '@inertiajs/react'

/**
 * A field's error: the form's own, from its last submit, or else the one
 * Keyring flashed on a redirect to this page, such as a sign in that
 * expired and was sent back to the login page, or a code it wouldn't send
 * yet (`429` on `code`). A form only reads the errors of its own submits,
 * so those reach the page's `errors` prop alone.
 */
export function useFieldErrors(own: Partial<Record<string, string>>) {
  const { errors } = usePage().props

  return (field: string): string | undefined => own[field] ?? errors?.[field]
}
