import { Form, usePage } from '@inertiajs/react'
import { Button } from '@/components/ui/button'
import { InputError } from '@/components/ui/input'
import AuthLayout from '@/layouts/auth-layout'

interface Props {
  code: string | null
  sameBrowser: boolean
  url: string | null
  expiresAt: string | null
}

/**
 * Keyring's `sign-in-link` page, which the "Sign in" button beside an
 * emailed code opens once `email_codes` sends one (`with_link()`). Only in
 * the browser that started the sign in does it have a button, posting the
 * code to `url`. Anywhere else it asks for the code to be typed there, and
 * once the link has ended it says so.
 */
export default function SignInLink({ code, sameBrowser, url, expiresAt }: Props) {
  // A failed post usually ends the link, so its error shows in every branch.
  const error = usePage().props.errors?.code

  if (sameBrowser && url !== null) {
    return (
      <AuthLayout title="Sign in" description="Finish signing in with the code from your email.">
        <Form action={url} method="post" transform={data => ({ ...data, code })} className="grid gap-4">
          {({ processing, errors }) => (
            <>
              <InputError message={errors.code} />
              <Button type="submit" disabled={processing}>Sign in</Button>
            </>
          )}
        </Form>
      </AuthLayout>
    )
  }

  return expiresAt !== null
    ? (
        <AuthLayout title="Use the browser you started in" description="This button only works in the browser where you started signing in.">
          <div className="grid gap-4">
            <InputError message={error} />
            <p className="text-sm">Type the code from the email in that browser instead.</p>
            <p className="text-sm text-muted">If you didn’t start signing in, don’t type it anywhere, and change your password.</p>
          </div>
        </AuthLayout>
      )
    : (
        <AuthLayout title="This link has ended" description="It has expired or has been used.">
          <div className="grid gap-4">
            <InputError message={error} />
            <p className="text-sm">Go back to where you started signing in, and send a new code from there.</p>
          </div>
        </AuthLayout>
      )
}
