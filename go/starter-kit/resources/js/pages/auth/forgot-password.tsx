import { Form, Head } from '@inertiajs/react'
import InputError from '@/components/input-error'
import StatusMessage from '@/components/status-message'
import TextLink from '@/components/text-link'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Spinner } from '@/components/ui/spinner'

/** Keyring's `forgot-password` page, posting to `POST /forgot-password`. */
export default function ForgotPassword({ status }: { status: string | null }) {
  return (
    <>
      <Head title="Forgot password" />

      <StatusMessage status={status} className="mb-4 text-center" />

      <div className="space-y-6">
        <Form action="/forgot-password" method="post">
          {({ processing, errors }) => (
            <>
              <div className="grid gap-2">
                <Label htmlFor="email">Email address</Label>
                <Input id="email" type="email" name="email" required autoComplete="email" autoFocus placeholder="email@example.com" />
                <InputError message={errors.email} />
              </div>

              <div className="my-6 flex items-center justify-start">
                <Button className="w-full" disabled={processing}>
                  {processing && <Spinner />}
                  Email password reset link
                </Button>
              </div>
            </>
          )}
        </Form>

        <div className="space-x-1 text-center text-sm text-muted-foreground">
          <span>Or, return to</span>
          <TextLink href="/login">sign in</TextLink>
        </div>
      </div>
    </>
  )
}

ForgotPassword.layout = {
  title: 'Forgot password',
  description: 'Enter your email to receive a password reset link',
}
