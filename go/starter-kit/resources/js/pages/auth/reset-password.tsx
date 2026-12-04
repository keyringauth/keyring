import { Form, Head } from '@inertiajs/react'
import InputError from '@/components/input-error'
import PasswordInput from '@/components/password-input'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Spinner } from '@/components/ui/spinner'

/**
 * Keyring's `reset-password` page, which the emailed link opens. The token
 * is posted in the body to `POST /reset-password`, never put back in a URL.
 */
export default function ResetPassword({ token, email }: { token: string, email: string }) {
  return (
    <>
      <Head title="Reset password" />

      <Form
        action="/reset-password"
        method="post"
        transform={data => ({ ...data, token, email })}
        resetOnSuccess={['password', 'password_confirmation']}
        resetOnError={['password', 'password_confirmation']}
      >
        {({ processing, errors }) => (
          <div className="grid gap-6">
            <div className="grid gap-2">
              <Label htmlFor="email">Email</Label>
              <Input id="email" type="email" name="email" autoComplete="username" value={email} className="mt-1 block w-full" readOnly />
              <InputError message={errors.email} className="mt-2" />
            </div>

            <div className="grid gap-2">
              <Label htmlFor="password">Password</Label>
              <PasswordInput
                id="password"
                name="password"
                required
                autoComplete="new-password"
                className="mt-1 block w-full"
                autoFocus
                placeholder="Password"
              />
              <InputError message={errors.password} />
            </div>

            <div className="grid gap-2">
              <Label htmlFor="password_confirmation">Confirm password</Label>
              <PasswordInput
                id="password_confirmation"
                name="password_confirmation"
                required
                autoComplete="new-password"
                className="mt-1 block w-full"
                placeholder="Confirm password"
              />
              <InputError message={errors.password_confirmation} className="mt-2" />
            </div>

            <InputError message={errors.token} />

            <Button type="submit" className="mt-4 w-full" disabled={processing}>
              {processing && <Spinner />}
              Reset password
            </Button>
          </div>
        )}
      </Form>
    </>
  )
}

ResetPassword.layout = {
  title: 'Reset password',
  description: 'Please enter your new password below',
}
