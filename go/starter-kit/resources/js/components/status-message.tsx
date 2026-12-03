import { usePage } from '@inertiajs/react'

/**
 * The status Keyring or the app flashed after the last change, as a
 * sentence: "Your password has been updated." and the like. Pass `status`
 * to show a page's own `status` prop instead.
 */
export default function StatusMessage({ status }: { status?: string | null }) {
  const { statusMessage } = usePage().props
  const message = status ?? statusMessage

  return message ? (
    <div role="status" className="rounded-md border border-success/30 bg-success/10 px-3 py-2 text-sm text-success">
      {message}
    </div>
  ) : null
}
