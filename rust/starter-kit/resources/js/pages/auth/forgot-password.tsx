import { useForm } from '@inertiajs/react'
import type { FormEvent } from 'react'
import StatusMessage from '@/components/status-message'
import TextLink from '@/components/text-link'
import { Button } from '@/components/ui/button'
import { Field } from '@/components/ui/input'
import AuthLayout from '@/layouts/auth-layout'

/** Keyring's `forgot-password` page, posting to `POST /forgot-password`. */
export default function ForgotPassword({ status }: { status: string | null }) {
  const form = useForm({ email: '' })

  function submit(event: FormEvent) {
    event.preventDefault()
    form.post('/forgot-password')
  }

  return (
    <AuthLayout title="Forgot your password?" description="Enter your email address and we'll send you a link to choose a new one.">
      <div className="grid gap-4">
        <StatusMessage status={status} />

        <form onSubmit={submit} className="grid gap-4">
          <Field id="email" label="Email address" type="email" required autoFocus autoComplete="email" value={form.data.email} onChange={e => form.setData('email', e.target.value)} error={form.errors.email} />
          <Button type="submit" disabled={form.processing}>Email me a reset link</Button>
        </form>

        <p className="text-center text-sm text-muted">
          Or, return to <TextLink href="/login">sign in</TextLink>
        </p>
      </div>
    </AuthLayout>
  )
}
