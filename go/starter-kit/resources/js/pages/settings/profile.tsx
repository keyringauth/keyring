import { Form, Head, useForm, usePage } from '@inertiajs/react'
import { json } from '@keyringjs/keyring/react'
import { MailCheck } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import AlertError from '@/components/alert-error'
import Heading from '@/components/heading'
import InputError from '@/components/input-error'
import StatusMessage from '@/components/status-message'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Spinner } from '@/components/ui/spinner'
import { attempt, refresh } from '@/keyring/requests'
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
  const email = useForm({ email: '' })
  const [cancelling, setCancelling] = useState(false)
  const [cancelError, setCancelError] = useState<string | null>(null)

  async function cancelEmailChange() {
    setCancelling(true)
    const { result, errors } = await attempt(() => json('DELETE', '/user/email'))
    setCancelling(false)
    setCancelError(errors?.message ?? null)

    if (result !== undefined) {
      refresh(['pendingEmail'])
    }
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
    <>
      <Head title="Profile settings" />

      <h1 className="sr-only">Profile settings</h1>

      <StatusMessage />

      <div className="space-y-6">
        <Heading variant="small" title="Profile" description="Update your name" />

        <Form action="/settings/profile" method="patch" options={{ preserveScroll: true }} className="space-y-6">
          {({ processing, errors }) => (
            <>
              <div className="grid gap-2">
                <Label htmlFor="name">Name</Label>
                <Input
                  id="name"
                  className="mt-1 block w-full"
                  defaultValue={auth.user?.name}
                  name="name"
                  required
                  autoComplete="name"
                  placeholder="Full name"
                />
                <InputError className="mt-2" message={errors.name} />
              </div>

              <div className="flex items-center gap-4">
                <Button disabled={processing}>
                  {processing && <Spinner />}
                  Save
                </Button>
              </div>
            </>
          )}
        </Form>
      </div>

      <div className="space-y-6">
        <Heading
          variant="small"
          title="Email address"
          description={`You sign in with ${auth.user?.email}. A new address is only used once you've confirmed it from the email we send there.`}
        />

        {pendingEmail && (
          <Alert>
            <MailCheck />
            <AlertTitle>Waiting for confirmation</AlertTitle>
            <AlertDescription>
              <p>
                {pendingEmail.confirmed ? (
                  <>
                    <strong>{pendingEmail.email}</strong> is confirmed. Waiting for your current address to confirm the change too
                  </>
                ) : (
                  <>
                    Waiting for <strong>{pendingEmail.email}</strong> to be confirmed
                    {pendingEmail.needsCurrentConfirmation && ', and for your current address to confirm the change'}
                  </>
                )}
                , until {formatDate(pendingEmail.expiresAt)}. The links are in your email.
              </p>
              {cancelError && <AlertError errors={[cancelError]} />}
              <Button variant="outline" size="sm" className="mt-1" disabled={cancelling} onClick={() => void cancelEmailChange()}>
                {cancelling && <Spinner />}
                Cancel the change
              </Button>
            </AlertDescription>
          </Alert>
        )}

        <form onSubmit={changeEmail} className="space-y-6">
          <div className="grid gap-2">
            <Label htmlFor="email">New email address</Label>
            <Input
              id="email"
              type="email"
              className="mt-1 block w-full"
              name="email"
              required
              autoComplete="email"
              placeholder="Email address"
              value={email.data.email}
              onChange={e => email.setData('email', e.target.value)}
            />
            <InputError className="mt-2" message={email.errors.email} />
          </div>

          <div className="flex items-center gap-4">
            <Button type="submit" disabled={email.processing}>
              {email.processing && <Spinner />}
              Change email
            </Button>
          </div>
        </form>
      </div>
    </>
  )
}

Profile.layout = {
  breadcrumbs: [
    {
      title: 'Profile settings',
      href: '/settings/profile',
    },
  ],
}
