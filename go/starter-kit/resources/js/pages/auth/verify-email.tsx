import { Link, useForm } from '@inertiajs/react'
import type { FormEvent } from 'react'
import StatusMessage from '@/components/status-message'
import { Button } from '@/components/ui/button'
import AuthLayout from '@/layouts/auth-layout'

/** Keyring's `verify-email` page, for a signed-in user whose address isn't verified yet. */
export default function VerifyEmail({ status }: { status: string | null }) {
  const form = useForm({})

  function submit(event: FormEvent) {
    event.preventDefault()
    form.post('/email/verification-notification')
  }

  return (
    <AuthLayout title="Verify your email" description="Follow the link we just emailed you to verify your address.">
      <div className="grid gap-4">
        <StatusMessage status={status} />

        <form onSubmit={submit}>
          <Button type="submit" variant="secondary" className="w-full" disabled={form.processing}>Send the link again</Button>
        </form>

        <Link href="/logout" method="post" as="button" className="text-center text-sm underline">Sign out</Link>
      </div>
    </AuthLayout>
  )
}
