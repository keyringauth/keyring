import { Form, Head } from '@inertiajs/react'
import StatusMessage from '@/components/status-message'
import TextLink from '@/components/text-link'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'

/** Keyring's `verify-email` page, for a signed-in user whose address isn't verified yet. */
export default function VerifyEmail({ status }: { status: string | null }) {
  return (
    <>
      <Head title="Email verification" />

      <StatusMessage status={status} className="mb-4 text-center" />

      <Form action="/email/verification-notification" method="post" className="space-y-6 text-center">
        {({ processing }) => (
          <>
            <Button disabled={processing} variant="secondary">
              {processing && <Spinner />}
              Resend verification email
            </Button>

            <TextLink href="/logout" method="post" as="button" className="mx-auto block text-sm">
              Sign out
            </TextLink>
          </>
        )}
      </Form>
    </>
  )
}

VerifyEmail.layout = {
  title: 'Email verification',
  description: 'Please verify your email address by clicking on the link we just emailed to you.',
}
