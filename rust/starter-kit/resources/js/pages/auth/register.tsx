import { Form, Head, usePage } from '@inertiajs/react'
import InputError from '@/components/input-error'
import PasswordInput from '@/components/password-input'
import TextLink from '@/components/text-link'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Spinner } from '@/components/ui/spinner'

/**
 * Keyring's `register` page, posting to `POST /register`. By default Keyring
 * never says whether an address already has an account: everyone goes back
 * to the login page, and the new account's verification link arrives by
 * email. Without passwords (PASSWORD_SIGN_IN=false), it asks for a name and
 * an address, and the new account signs in with an emailed code.
 */
export default function Register() {
  const { passwords } = usePage().props

  return (
    <>
      <Head title="Register" />

      <Form
        action="/register"
        method="post"
        resetOnSuccess={['password', 'password_confirmation']}
        resetOnError={['password', 'password_confirmation']}
        disableWhileProcessing
        className="flex flex-col gap-6"
      >
        {({ processing, errors }) => (
          <>
            <div className="grid gap-6">
              <div className="grid gap-2">
                <Label htmlFor="name">Name</Label>
                <Input id="name" type="text" required autoFocus autoComplete="name" name="name" placeholder="Full name" />
                <InputError message={errors.name} className="mt-2" />
              </div>

              <div className="grid gap-2">
                <Label htmlFor="email">Email address</Label>
                <Input id="email" type="email" required autoComplete="email" name="email" placeholder="email@example.com" />
                <InputError message={errors.email} />
              </div>

              {passwords && (
                <>
                  <div className="grid gap-2">
                    <Label htmlFor="password">Password</Label>
                    <PasswordInput id="password" required autoComplete="new-password" name="password" placeholder="Password" />
                    <InputError message={errors.password} />
                  </div>

                  <div className="grid gap-2">
                    <Label htmlFor="password_confirmation">Confirm password</Label>
                    <PasswordInput
                      id="password_confirmation"
                      required
                      autoComplete="new-password"
                      name="password_confirmation"
                      placeholder="Confirm password"
                    />
                    <InputError message={errors.password_confirmation} />
                  </div>
                </>
              )}

              <Button type="submit" className="mt-2 w-full">
                {processing && <Spinner />}
                Create account
              </Button>
            </div>

            <div className="text-center text-sm text-muted-foreground">
              Already have an account?{' '}
              <TextLink href="/login">
                Sign in
              </TextLink>
            </div>
          </>
        )}
      </Form>
    </>
  )
}

Register.layout = {
  title: 'Create an account',
  description: 'Enter your details below to create your account',
}
