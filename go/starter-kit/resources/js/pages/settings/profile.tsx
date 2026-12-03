import { router, useForm, usePage } from '@inertiajs/react'
import type { FormEvent } from 'react'
import Heading from '@/components/heading'
import StatusMessage from '@/components/status-message'
import { Button } from '@/components/ui/button'
import { Field } from '@/components/ui/input'
import SettingsLayout from '@/layouts/settings-layout'
import { formatDate } from '@/lib/utils'

interface PendingEmail {
  email: string
  confirmed: boolean
  needsCurrentConfirmation: boolean
  expiresAt: string | null
}

/**
 * The name, saved by the app (`PATCH /settings/profile`), and the email
 * address, changed through Keyring's `POST /user/email`: the new address
 * gets a link to confirm it before it's used, and the old one a link to
 * undo the change.
 */
export default function Profile({ pendingEmail }: { pendingEmail: PendingEmail | null }) {
  const { auth } = usePage().props
  const profile = useForm({ name: auth.user?.name ?? '' })
  const email = useForm({ email: '' })

  function saveProfile(event: FormEvent) {
    event.preventDefault()
    profile.patch('/settings/profile', { preserveScroll: true })
  }

  function changeEmail(event: FormEvent) {
    event.preventDefault()

    // Keyring changes nothing for the address the account has, and answers
    // as if it had, so say so here instead.
    if (email.data.email.trim().toLowerCase() === auth.user?.email.toLowerCase()) {
      email.setError('email', 'That’s already your email address.')
      return
    }

    email.post('/user/email', { preserveScroll: true, onSuccess: () => email.reset() })
  }

  return (
    <SettingsLayout title="Profile">
      <StatusMessage />

      <section className="space-y-6">
        <Heading title="Profile" description="Your name, as the app shows it." />
        <form onSubmit={saveProfile} className="grid max-w-md gap-4">
          <Field id="name" label="Name" required autoComplete="name" value={profile.data.name} onChange={e => profile.setData('name', e.target.value)} error={profile.errors.name} />
          <Button type="submit" className="justify-self-start" disabled={profile.processing}>Save</Button>
        </form>
      </section>

      <section className="space-y-6">
        <Heading title="Email address" description={`You sign in with ${auth.user?.email}. A new address is only used once you've confirmed it from the email we send there.`} />

        {pendingEmail && (
          <div className="max-w-md space-y-3 rounded-md border bg-card p-4 text-sm">
            <p>
              {pendingEmail.confirmed ? (
                <>
                  <strong>{pendingEmail.email}</strong> is confirmed. Waiting for your current address to confirm the
                  change too
                </>
              ) : (
                <>
                  Waiting for <strong>{pendingEmail.email}</strong> to be confirmed
                  {pendingEmail.needsCurrentConfirmation && ', and for your current address to confirm the change'}
                </>
              )}
              , until {formatDate(pendingEmail.expiresAt)}. The links are in your email.
            </p>
            <Button variant="secondary" onClick={() => router.delete('/user/email', { preserveScroll: true })}>Cancel the change</Button>
          </div>
        )}

        <form onSubmit={changeEmail} className="grid max-w-md gap-4">
          <Field id="email" label="New email address" type="email" required autoComplete="email" value={email.data.email} onChange={e => email.setData('email', e.target.value)} error={email.errors.email} />
          <Button type="submit" className="justify-self-start" disabled={email.processing}>Change email</Button>
        </form>
      </section>
    </SettingsLayout>
  )
}
