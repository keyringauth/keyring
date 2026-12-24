import { Form, Head, usePage } from '@inertiajs/react'
import InputError from '@/components/input-error'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'

interface Props {
  device: string
  url: string
  expires: string
  signature: string
}

/**
 * Keyring's `device-report` page: the "this wasn't me" link in the email
 * about a sign in from a new device. The button signs that device out,
 * posting `expires` and `signature` in the body to `url`.
 */
export default function DeviceReport({ url, expires, signature }: Props) {
  const { passwords } = usePage().props

  return (
    <>
      <Head title="Wasn't you?" />

      <Form action={url} method="post" transform={data => ({ ...data, expires, signature })} className="space-y-4">
        {({ processing, errors }) => (
          <>
            <InputError message={errors.signature ?? errors.device} className="text-center" />
            <Button type="submit" variant="destructive" className="w-full" disabled={processing}>
              {processing && <Spinner />}
              Sign that device out
            </Button>
            <p className="text-center text-sm text-muted-foreground">{passwords ? 'Then change your password, and check your sign-in methods.' : 'Then check your sign-in methods.'}</p>
          </>
        )}
      </Form>
    </>
  )
}

DeviceReport.layout = ({ device }: Props) => ({
  title: 'Wasn’t you?',
  description: `This signs ${device} out of your account.`,
})
