import { Link, usePage } from '@inertiajs/react'
import { useState } from 'react'
import AddSignInMethod, { RecoveryCodeList, type Added } from '@/components/add-sign-in-method'
import Heading from '@/components/heading'
import SignInMethods, { type ManagedAuthenticator } from '@/components/sign-in-methods'
import StatusMessage from '@/components/status-message'
import { buttonClasses } from '@/components/ui/button'
import SettingsLayout from '@/layouts/settings-layout'
import { formatDate } from '@/lib/utils'

interface Props {
  /** From `Keyring.SignInMethods()`, in handlers/settings/settings.go. */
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
  const { status } = usePage().props
  const [added, setAdded] = useState<Added | null>(null)
  // Offered once any codes shown are saved, while the account has a second
  // factor: emailed codes aren't one, and once the only one is removed the
  // page it leads to sends the user back here.
  const carryOn = added?.continue && methods.hasSecondFactor && (
    <Link href={added.continue} className={buttonClasses('primary', 'justify-self-start')}>Continue</Link>
  )

  return (
    <SettingsLayout title="Sign-in methods">
      {/* Once they've a second factor, why they were sent here is out of
          date. Emailed codes don't count. */}
      {status === 'enroll-first' ? !methods.hasSecondFactor && (
        <div role="alert" className="rounded-md border border-danger/30 bg-danger/10 px-3 py-2 text-sm">
          Add a second way to sign in, such as a passkey or an authenticator app, before you carry on. An emailed code doesn't count.
        </div>
      ) : (
        <StatusMessage />
      )}

      {added?.recoveryCodes && (
        <section className="grid max-w-md gap-4 rounded-md border bg-card p-4">
          <Heading title="Your recovery codes" description="Save these somewhere safe: they get you back in if you lose your other methods. Each works once." />
          <RecoveryCodeList codes={added.recoveryCodes} />
          <button type="button" className={buttonClasses('secondary', 'justify-self-start')} onClick={() => setAdded({ ...added, recoveryCodes: undefined })}>
            I've saved them
          </button>
        </section>
      )}

      {added && !added.recoveryCodes && carryOn}

      <section className="space-y-4">
        <Heading
          title="Sign-in methods"
          description={methods.hasSecondFactor ? 'Your account asks for a second factor when you sign in with your password.' : 'Add a passkey or a second factor to keep your account safe.'}
        />
        {/* Only while the freeze holds one of their methods: a brand-new
            account can be frozen with nothing to freeze. */}
        {methods.frozen && methods.authenticators.some(a => a.frozen) && (
          <p className="text-sm text-muted">{methods.frozen.message} (until {formatDate(methods.frozen.until)})</p>
        )}
        <SignInMethods authenticators={methods.authenticators} />
      </section>

      <section className="space-y-4">
        <Heading title="Add a sign-in method" />
        <AddSignInMethod enrollable={methods.enrollable} passwordToAdd={methods.passwordToAdd} onAdded={setAdded} />
      </section>
    </SettingsLayout>
  )
}
