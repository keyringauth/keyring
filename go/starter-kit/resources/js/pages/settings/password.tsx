import { useForm, usePage } from '@inertiajs/react'
import type { FormEvent } from 'react'
import Heading from '@/components/heading'
import StatusMessage from '@/components/status-message'
import { Button } from '@/components/ui/button'
import { Checkbox, Field } from '@/components/ui/input'
import SettingsLayout from '@/layouts/settings-layout'

/**
 * Changing the password, through Keyring's `PUT /user/password`. It's also
 * where Keyring sends a user it holds until they choose a new password
 * (`password_change_url`), with the `change-password` status.
 */
export default function Password({ hasPassword }: { hasPassword: boolean }) {
  const { status } = usePage().props
  const form = useForm({ current_password: '', password: '', password_confirmation: '', sign_out_others: true })

  function submit(event: FormEvent) {
    event.preventDefault()
    form.put('/user/password', {
      preserveScroll: true,
      onFinish: () => form.reset('current_password', 'password', 'password_confirmation'),
    })
  }

  return (
    <SettingsLayout title="Password">
      <StatusMessage />

      <section className="space-y-6">
        <Heading
          title={hasPassword ? 'Change your password' : 'Set a password'}
          description={status === 'change-password' ? 'Choose a new password to carry on.' : 'Use a long password you don’t use anywhere else.'}
        />

        <form onSubmit={submit} className="grid max-w-md gap-4">
          {hasPassword && (
            <Field id="current_password" label="Current password" type="password" required autoComplete="current-password" value={form.data.current_password} onChange={e => form.setData('current_password', e.target.value)} error={form.errors.current_password} />
          )}
          <Field id="password" label="New password" type="password" required autoComplete="new-password" value={form.data.password} onChange={e => form.setData('password', e.target.value)} error={form.errors.password} />
          <Field id="password_confirmation" label="Confirm password" type="password" required autoComplete="new-password" value={form.data.password_confirmation} onChange={e => form.setData('password_confirmation', e.target.value)} error={form.errors.password_confirmation} />
          <Checkbox label="Sign out my other sessions" checked={form.data.sign_out_others} onChange={e => form.setData('sign_out_others', e.target.checked)} />
          <Button type="submit" className="justify-self-start" disabled={form.processing}>Save password</Button>
        </form>
      </section>
    </SettingsLayout>
  )
}
