import { Form } from '@inertiajs/react'
import { Button } from '@/components/ui/button'
import { InputError } from '@/components/ui/input'
import AuthLayout from '@/layouts/auth-layout'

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
export default function DeviceReport({ device, url, expires, signature }: Props) {
  return (
    <AuthLayout title="Wasn't you?" description={<>This signs <strong>{device}</strong> out of your account.</>}>
      <Form action={url} method="post" transform={data => ({ ...data, expires, signature })} className="grid gap-4">
        {({ processing, errors }) => (
          <>
            <InputError message={errors.signature ?? errors.device} />
            <Button type="submit" variant="danger" disabled={processing}>Sign that device out</Button>
            <p className="text-sm text-muted">Then change your password, and check your sign-in methods.</p>
          </>
        )}
      </Form>
    </AuthLayout>
  )
}
