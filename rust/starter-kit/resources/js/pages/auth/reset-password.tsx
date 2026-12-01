import { useForm } from '@inertiajs/react'
import type { FormEvent } from 'react'
import { Button } from '@/components/ui/button'
import { Field } from '@/components/ui/input'
import AuthLayout from '@/layouts/auth-layout'

/**
 * Keyring's `reset-password` page, which the emailed link opens. The token
 * is posted in the body to `POST /reset-password`, never put back in a URL.
 */
export default function ResetPassword({ token, email }: { token: string, email: string }) {
  const form = useForm({ token, email, password: '', password_confirmation: '' })

  function submit(event: FormEvent) {
    event.preventDefault()
    form.post('/reset-password', { onFinish: () => form.reset('password', 'password_confirmation') })
  }

  return (
    <AuthLayout title="Choose a new password" description="Enter your new password below.">
      <form onSubmit={submit} className="grid gap-4">
        <Field id="email" label="Email address" type="email" readOnly autoComplete="username" value={form.data.email} error={form.errors.email} />
        <Field id="password" label="New password" type="password" required autoFocus autoComplete="new-password" value={form.data.password} onChange={e => form.setData('password', e.target.value)} error={form.errors.password} />
        <Field id="password_confirmation" label="Confirm password" type="password" required autoComplete="new-password" value={form.data.password_confirmation} onChange={e => form.setData('password_confirmation', e.target.value)} error={form.errors.password_confirmation} />
        {form.errors.token && <p className="text-sm text-danger">{form.errors.token}</p>}
        <Button type="submit" disabled={form.processing}>Reset password</Button>
      </form>
    </AuthLayout>
  )
}
