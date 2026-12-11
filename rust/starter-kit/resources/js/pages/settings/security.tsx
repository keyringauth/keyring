import { Head, Link, usePage } from '@inertiajs/react'
import { ArrowRight, LockKeyhole, ShieldExclamationPoint, Snowflake } from 'lucide-react'
import { useState } from 'react'
import AddSignInMethod, { type Added } from '@/components/add-sign-in-method'
import Heading from '@/components/heading'
import RecoveryCodeList from '@/components/recovery-codes'
import SignInMethods, { type ManagedAuthenticator } from '@/components/sign-in-methods'
import StatusMessage from '@/components/status-message'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { formatDate } from '@/lib/utils'

interface Props {
  /** From `laravel_keyring::sign_in_methods()`, in src/routes.rs. */
  methods: {
    authenticators: ManagedAuthenticator[]
    enrollable: string[]
    passwordToAdd: string[]
    frozen: { reason: string, until: string, message: string } | null
    hasSecondFactor: boolean
  }
}

/**
 * The user's sign-in methods. It's also Keyring's `enrollment_url`: a user
 * who has to add a second factor before going on (the `enroll-first`
 * status) lands here, and once they've added one, Keyring's answer carries
 * the page they were going to as `continue`.
 */
export default function Security({ methods }: Props) {
  const { status, passwords } = usePage().props
  const [added, setAdded] = useState<Added | null>(null)
  // Offered once any codes shown are saved, while the account has a second
  // factor: emailed codes aren't one, and once the only one is removed the
  // page it leads to sends the user back here.
  const carryOn = added?.continue && methods.hasSecondFactor && (
    <Button asChild className="w-fit">
      <Link href={added.continue}>
        Continue
        <ArrowRight />
      </Link>
    </Button>
  )

  return (
    <>
      <Head title="Security settings" />

      <h1 className="sr-only">Security settings</h1>

      {/* Once they've a second factor, why they were sent here is out of
          date. Emailed codes don't count. */}
      {status === 'enroll-first' ? !methods.hasSecondFactor && (
        <Alert variant="destructive">
          <ShieldExclamationPoint />
          <AlertTitle>Add a second factor to carry on</AlertTitle>
          <AlertDescription>
            {/* Without a password, only a passkey that checks it's you is two factors on its own. */}
            {passwords
              ? 'Add a second way to sign in, such as a passkey or an authenticator app, before you carry on. An emailed code doesn\'t count.'
              : 'Add a passkey before you carry on. Without a password, a security key, an authenticator app or an emailed code doesn\'t count on its own.'}
          </AlertDescription>
        </Alert>
      ) : (
        <StatusMessage />
      )}

      {added?.recoveryCodes && (
        <Card>
          <CardHeader>
            <CardTitle className="flex gap-3">
              <LockKeyhole className="size-4" aria-hidden="true" />
              Your recovery codes
            </CardTitle>
            <CardDescription>
              Save these somewhere safe, such as a password manager: they get you back in if you lose your other methods. Each works once.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <RecoveryCodeList
              codes={added.recoveryCodes}
              actions={<Button onClick={() => setAdded({ ...added, recoveryCodes: undefined })}>I've saved them</Button>}
            />
          </CardContent>
        </Card>
      )}

      {added && !added.recoveryCodes && carryOn}

      <div className="space-y-6">
        <Heading
          variant="small"
          title="Sign-in methods"
          description={methods.hasSecondFactor ? `Your account asks for a second factor when you sign in with ${passwords ? 'your password' : 'an emailed code'}` : 'Add a passkey or a second factor to keep your account safe'}
        />
        {/* Only while the freeze holds one of their methods: a brand-new
            account can be frozen with nothing to freeze. */}
        {methods.frozen && methods.authenticators.some(a => a.frozen) && (
          <Alert>
            <Snowflake />
            <AlertTitle>Changes are paused</AlertTitle>
            <AlertDescription>{methods.frozen.message} (until {formatDate(methods.frozen.until)})</AlertDescription>
          </Alert>
        )}
        <SignInMethods authenticators={methods.authenticators} />
      </div>

      <div className="space-y-6">
        <Heading variant="small" title="Add a sign-in method" description="Passkeys, security keys, authenticator apps and more" />
        <AddSignInMethod enrollable={methods.enrollable} passwordToAdd={methods.passwordToAdd} onAdded={setAdded} />
      </div>
    </>
  )
}

Security.layout = {
  breadcrumbs: [
    {
      title: 'Security settings',
      href: '/settings/security',
    },
  ],
}
