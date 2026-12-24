import { Form, Head, usePage } from '@inertiajs/react'
import type { SignInLinkProps } from '@keyringjs/keyring/react'
import InputError from '@/components/input-error'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'

/**
 * Keyring's `sign-in-link` page, which the "Sign in" button beside an
 * emailed code opens once `email_codes` sends one (`with_link()`). Only in
 * the browser that started the sign in does it have a button, posting the
 * code to `url`. Anywhere else it asks for the code to be typed there, and
 * once the link has ended it says so.
 */
export default function SignInLink(props: SignInLinkProps) {
  const { code, url } = props
  // A failed post usually ends the link, so its error shows in every branch.
  const { errors, passwords } = usePage().props
  const error = errors?.code
  const { title } = SignInLink.layout(props)

  return (
    <>
      <Head title={title} />

      {url !== null && props.sameBrowser ? (
        <Form action={url} method="post" transform={data => ({ ...data, code })} className="space-y-4">
          {({ processing, errors }) => (
            <>
              <InputError message={errors.code} className="text-center" />
              <Button type="submit" className="w-full" disabled={processing}>
                {processing && <Spinner />}
                Sign in
              </Button>
            </>
          )}
        </Form>
      ) : props.expiresAt !== null ? (
        <div className="space-y-4 text-center text-sm">
          <InputError message={error} />
          <p>Type the code from the email in that browser instead.</p>
          <p className="text-muted-foreground">{passwords ? 'If you didn’t start signing in, don’t type it anywhere, and change your password.' : 'If you didn’t start signing in, don’t type it anywhere, and check your sign-in methods.'}</p>
        </div>
      ) : (
        <div className="space-y-4 text-center text-sm">
          <InputError message={error} />
          <p>Go back to where you started signing in, and send a new code from there.</p>
        </div>
      )}
    </>
  )
}

SignInLink.layout = ({ sameBrowser, url, expiresAt }: SignInLinkProps) => {
  if (sameBrowser && url !== null) {
    return { title: 'Sign in', description: 'Finish signing in with the code from your email.' }
  }

  return expiresAt !== null
    ? { title: 'Use the browser you started in', description: 'This button only works in the browser where you started signing in.' }
    : { title: 'This link has ended', description: 'It has expired or has been used.' }
}
