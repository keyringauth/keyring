import { useForm } from '@inertiajs/react'
import type { FormEvent } from 'react'
import TextLink from '@/components/text-link'
import { Button } from '@/components/ui/button'
import { Field } from '@/components/ui/input'
import AuthLayout from '@/layouts/auth-layout'

/**
 * Keyring's `register` page, posting to `POST /register`. By default Keyring
 * never says whether an address already has an account: everyone goes back
 * to the login page, and the new account's verification link arrives by
 * email.
 */
export default function Register() {
  const form = useForm({ name: '', email: '', password: '', password_confirmation: '' })

  function submit(event: FormEvent) {
    event.preventDefault()
    form.post('/register', { onFinish: () => form.reset('password', 'password_confirmation') })
  }

  return (
    <AuthLayout title="Create an account" description="Enter your details below to create your account.">
      <form onSubmit={submit} className="grid gap-4">
        <Field id="name" label="Name" required autoFocus autoComplete="name" value={form.data.name} onChange={e => form.setData('name', e.target.value)} error={form.errors.name} />
        <Field id="email" label="Email address" type="email" required autoComplete="email" value={form.data.email} onChange={e => form.setData('email', e.target.value)} error={form.errors.email} />
        <Field id="password" label="Password" type="password" required autoComplete="new-password" value={form.data.password} onChange={e => form.setData('password', e.target.value)} error={form.errors.password} />
        <Field id="password_confirmation" label="Confirm password" type="password" required autoComplete="new-password" value={form.data.password_confirmation} onChange={e => form.setData('password_confirmation', e.target.value)} error={form.errors.password_confirmation} />

        <Button type="submit" disabled={form.processing}>Create account</Button>

        <p className="text-center text-sm text-muted">
          Already have an account? <TextLink href="/login">Sign in</TextLink>
        </p>
      </form>
    </AuthLayout>
  )
}
