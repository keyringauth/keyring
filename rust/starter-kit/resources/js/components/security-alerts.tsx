import { Link, usePage } from '@inertiajs/react'
import { useState } from 'react'
import { formatDate } from '@/lib/utils'
import type { KeyringAlert } from '@/types'

const descriptions: Record<string, string> = {
  second_factor_failed: 'Someone entered your password but failed your second step',
  device_reported: 'A device was reported as not you',
  email_change_reverted: 'A change of your email address was undone',
  clone_suspected: 'A copy of one of your sessions may have been used',
  remember_me_reused: 'A "remember me" cookie was used twice',
  session_contested: 'One of your sessions was used from two places',
}

function describe(alert: KeyringAlert): string {
  const what = descriptions[alert.type] ?? alert.type.replaceAll('_', ' ')
  const where = alert.ip ? ` from ${alert.ip}` : ''

  return `${what}${where}, ${formatDate(alert.at)}.`
}

/**
 * The "was this you?" alerts Keyring flashes after a sign in: what
 * happened to the account that's worth asking the user about. Each comes
 * once, on the page after the sign in.
 */
export default function SecurityAlerts() {
  const { keyringAlerts } = usePage().props
  const [dismissed, setDismissed] = useState(false)

  if (dismissed || !keyringAlerts?.length) {
    return null
  }

  return (
    <div role="alert" className="mb-6 space-y-2 rounded-md border border-danger/30 bg-danger/10 p-4 text-sm">
      <p className="font-medium">Was this you?</p>
      <ul className="list-disc space-y-1 pl-5">
        {keyringAlerts.map(alert => <li key={`${alert.type}:${alert.at}`}>{describe(alert)}</li>)}
      </ul>
      <p>
        If not, <Link href="/settings/password" className="underline">change your password</Link> and check your{' '}
        <Link href="/settings/sessions" className="underline">sessions</Link>.{' '}
        <button type="button" className="underline" onClick={() => setDismissed(true)}>It was me</button>
      </p>
    </div>
  )
}
