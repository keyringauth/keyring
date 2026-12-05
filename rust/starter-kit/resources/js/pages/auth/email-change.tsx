import { Form, Head } from '@inertiajs/react'
import InputError from '@/components/input-error'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'

interface Props {
  action: 'confirm' | 'revert'
  url: string
  token: string
}

/**
 * Keyring's `email-change` page, which the links emailed about a change of
 * address open: to confirm the change, from the new address or the current
 * one (the page isn't told which), or to undo it from the old one. The
 * token is posted in the body to `url`.
 */
export default function EmailChange({ action, url, token }: Props) {
  const confirm = action === 'confirm'

  return (
    <>
      <Head title={confirm ? 'Confirm the email change' : 'Undo the email change'} />

      <Form action={url} method="post" transform={data => ({ ...data, token })} className="space-y-4">
        {({ processing, errors }) => (
          <>
            <InputError message={errors.token ?? errors.email} className="text-center" />
            <Button type="submit" variant={confirm ? 'default' : 'destructive'} className="w-full" disabled={processing}>
              {processing && <Spinner />}
              {confirm ? 'Confirm the change' : 'Undo the change'}
            </Button>
          </>
        )}
      </Form>
    </>
  )
}

EmailChange.layout = ({ action }: Props) => action === 'confirm'
  ? { title: 'Confirm the email change', description: 'Confirm the change to the email address you sign in with.' }
  : { title: 'Undo the email change', description: 'Didn’t change your email address? Undo the change, and your account goes back to this address.' }
