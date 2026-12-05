import { Form, Head } from '@inertiajs/react'
import InputError from '@/components/input-error'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'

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
export default function EmailVerification({ url, expires, signature }: Props) {
  return (
    <>
      <Head title="Verify your email" />

      <Form action={url} method="post" transform={data => ({ ...data, expires, signature })} className="space-y-4">
        {({ processing, errors }) => (
          <>
            <InputError message={errors.email ?? errors.signature} className="text-center" />
            <Button type="submit" className="w-full" disabled={processing}>
              {processing && <Spinner />}
              Verify my email address
            </Button>
          </>
        )}
      </Form>
    </>
  )
}

EmailVerification.layout = ({ email }: Props) => ({
  title: 'Verify your email',
  description: `Confirm that ${email} is your address.`,
})
