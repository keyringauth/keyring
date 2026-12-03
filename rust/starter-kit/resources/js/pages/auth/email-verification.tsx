import { Form } from '@inertiajs/react'
import { Button } from '@/components/ui/button'
import { InputError } from '@/components/ui/input'
import AuthLayout from '@/layouts/auth-layout'

interface Props {
  email: string
  url: string
  expires: string
  signature: string
}

/**
 * Keyring's `email-verification` page, which the emailed link opens.
 * Opening it does nothing: the button posts `expires` and `signature` in
 * the body to `url`, which never carries them.
 */
export default function EmailVerification({ email, url, expires, signature }: Props) {
  return (
    <AuthLayout title="Verify your email" description={<>Confirm that <strong>{email}</strong> is your address.</>}>
      <Form action={url} method="post" transform={data => ({ ...data, expires, signature })} className="grid gap-4">
        {({ processing, errors }) => (
          <>
            <InputError message={errors.email ?? errors.signature} />
            <Button type="submit" disabled={processing}>Verify my email address</Button>
          </>
        )}
      </Form>
    </AuthLayout>
  )
}
