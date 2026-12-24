import { Head, useForm, usePage } from '@inertiajs/react'
import { useRef, type FormEvent } from 'react'
import Heading from '@/components/heading'
import InputError from '@/components/input-error'
import PasswordInput from '@/components/password-input'
import StatusMessage from '@/components/status-message'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { Spinner } from '@/components/ui/spinner'

/**
 * Changing the password, through Keyring's `PUT /user/password`. It's also
 * where Keyring sends a user it holds until they choose a new password
 * (`password_change_url`), with the `change-password` status.
 */
export default function Password({ hasPassword, takesCurrentPassword }: { hasPassword: boolean, takesCurrentPassword?: boolean }) {
  const needsCurrent = takesCurrentPassword ?? hasPassword
  const { status } = usePage().props
  const form = useForm({ current_password: '', password: '', password_confirmation: '', sign_out_others: true })
  const passwordInput = useRef<HTMLInputElement>(null)
  const currentPasswordInput = useRef<HTMLInputElement>(null)

  function submit(event: FormEvent) {
    event.preventDefault()
    form.put('/user/password', {
      preserveScroll: true,
      onError: errors => {
        if (errors.password) {
          passwordInput.current?.focus()
        }

        if (errors.current_password) {
          currentPasswordInput.current?.focus()
        }
      },
      onFinish: () => form.reset('current_password', 'password', 'password_confirmation'),
    })
  }

  return (
    <>
      <Head title="Password settings" />

      <h1 className="sr-only">Password settings</h1>

      <div className="space-y-6">
        <Heading
          variant="small"
          title={hasPassword ? 'Update password' : 'Set a password'}
          description={status === 'change-password' ? 'Choose a new password to carry on.' : 'Ensure your account is using a long, random password to stay secure'}
        />

        <StatusMessage />

        <form onSubmit={submit} className="space-y-6">
          {needsCurrent && (
            <div className="grid gap-2">
              <Label htmlFor="current_password">Current password</Label>
              <PasswordInput
                id="current_password"
                ref={currentPasswordInput}
                name="current_password"
                required
                className="mt-1 block w-full"
                autoComplete="current-password"
                placeholder="Current password"
                value={form.data.current_password}
                onChange={e => form.setData('current_password', e.target.value)}
              />
              <InputError message={form.errors.current_password} />
            </div>
          )}

          <div className="grid gap-2">
            <Label htmlFor="password">New password</Label>
            <PasswordInput
              id="password"
              ref={passwordInput}
              name="password"
              required
              className="mt-1 block w-full"
              autoComplete="new-password"
              placeholder="New password"
              value={form.data.password}
              onChange={e => form.setData('password', e.target.value)}
            />
            <InputError message={form.errors.password} />
          </div>

          <div className="grid gap-2">
            <Label htmlFor="password_confirmation">Confirm password</Label>
            <PasswordInput
              id="password_confirmation"
              name="password_confirmation"
              required
              className="mt-1 block w-full"
              autoComplete="new-password"
              placeholder="Confirm password"
              value={form.data.password_confirmation}
              onChange={e => form.setData('password_confirmation', e.target.value)}
            />
            <InputError message={form.errors.password_confirmation} />
          </div>

          <div className="flex items-center space-x-3">
            <Checkbox
              id="sign_out_others"
              checked={form.data.sign_out_others}
              onCheckedChange={checked => form.setData('sign_out_others', checked === true)}
            />
            <Label htmlFor="sign_out_others">Sign out my other sessions</Label>
          </div>

          <div className="flex items-center gap-4">
            <Button type="submit" disabled={form.processing}>
              {form.processing && <Spinner />}
              Save
            </Button>
          </div>
        </form>
      </div>
    </>
  )
}

Password.layout = {
  breadcrumbs: [
    {
      title: 'Password settings',
      href: '/settings/password',
    },
  ],
}
