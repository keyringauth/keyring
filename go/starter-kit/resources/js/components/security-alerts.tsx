import { Link, usePage } from '@inertiajs/react'
import { ShieldExclamationPoint } from 'lucide-react'
import { useState } from 'react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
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

function describe(alert: KeyringAlert, passwords: boolean): string {
  const what = alert.type === 'second_factor_failed' && !passwords
    ? 'Someone got past your first step but failed your second step'
    : descriptions[alert.type] ?? alert.type.replaceAll('_', ' ')
  const where = alert.ip ? ` from ${alert.ip}` : ''

  return `${what}${where}, ${formatDate(alert.at)}.`
}

const linkClasses = 'text-foreground underline decoration-neutral-300 underline-offset-4 hover:decoration-current! dark:decoration-neutral-500'

/**
 * The "was this you?" alerts Keyring flashes after a sign in: what
 * happened to the account that's worth asking the user about. Each comes
 * once, on the page after the sign in.
 */
export default function SecurityAlerts() {
  const { keyringAlerts, passwords } = usePage().props
  const [dismissed, setDismissed] = useState(false)

  if (dismissed || !keyringAlerts?.length) {
    return null
  }

  return (
    <div className="px-4 pt-4">
      <Alert variant="destructive">
        <ShieldExclamationPoint />
        <AlertTitle>Was this you?</AlertTitle>
        <AlertDescription>
          <ul className="list-inside list-disc">
            {keyringAlerts.map(alert => <li key={`${alert.type}:${alert.at}`}>{describe(alert, passwords)}</li>)}
          </ul>
          {passwords
            ? (
                <p>
                  If not, <Link href="/settings/password" className={linkClasses}>change your password</Link> and check your{' '}
                  <Link href="/settings/sessions" className={linkClasses}>sessions</Link>.
                </p>
              )
            : (
                <p>
                  If not, check your <Link href="/settings/sessions" className={linkClasses}>sessions</Link> and your{' '}
                  <Link href="/settings/security" className={linkClasses}>sign-in methods</Link>.
                </p>
              )}
          <Button variant="outline" size="sm" className="mt-1" onClick={() => setDismissed(true)}>It was me</Button>
        </AlertDescription>
      </Alert>
    </div>
  )
}
