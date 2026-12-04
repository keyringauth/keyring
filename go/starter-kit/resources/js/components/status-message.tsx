import { usePage } from '@inertiajs/react'
import { cn } from '@/lib/utils'

/**
 * The status Keyring or the app flashed after the last change, as a
 * sentence: "Your password has been updated." and the like. Pass `status`
 * to show a page's own `status` prop instead.
 */
export default function StatusMessage({ status, className }: { status?: string | null, className?: string }) {
  const { statusMessage } = usePage().props
  const message = status ?? statusMessage

  return message ? (
    <div role="status" className={cn('text-sm font-medium text-green-600 dark:text-green-400', className)}>
      {message}
    </div>
  ) : null
}
