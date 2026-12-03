import { Form } from '@inertiajs/react'
import { Button } from '@/components/ui/button'
import { InputError } from '@/components/ui/input'
import AuthLayout from '@/layouts/auth-layout'

interface Props {
  action: 'confirm' | 'revert'
  url: string
  token: string
}

/**
 * Keyring's `email-change` page, which the links emailed about a change of
 * address open: to confirm the new address, or to undo the change from the
 * old one. The token is posted in the body to `url`.
 */
export default function EmailChange({ action, url, token }: Props) {
  const confirm = action === 'confirm'

  return (
    <AuthLayout
      title={confirm ? 'Confirm your new email' : 'Undo the email change'}
      description={confirm
        ? 'Confirm that this address is yours, and it becomes the one you sign in with.'
        : 'Didn’t change your email address? Undo the change, and your account goes back to this address.'}
    >
      <Form action={url} method="post" transform={data => ({ ...data, token })} className="grid gap-4">
        {({ processing, errors }) => (
          <>
            <InputError message={errors.token ?? errors.email} />
            <Button type="submit" variant={confirm ? 'primary' : 'danger'} disabled={processing}>
              {confirm ? 'Confirm my new email' : 'Undo the change'}
            </Button>
          </>
        )}
      </Form>
    </AuthLayout>
  )
}
