import { usePage } from '@inertiajs/react'
import { useChallenge, type ChallengeProps } from '@keyringjs/keyring/react'
import { useState } from 'react'
import { Checkbox, InputError } from '@/components/ui/input'
import { factors, fallback } from '@/keyring/factors'
import AuthLayout from '@/layouts/auth-layout'

/** The fields the factor components show errors on themselves. */
const factorFields = ['password', 'code', 'credential', 'sso', 'provider']

const prompts: Record<string, string> = {
  password: 'Enter your password to continue.',
  totp: 'Enter the code from your authenticator app.',
  'email-code': 'We’ll email you a code.',
  recovery: 'Enter one of the recovery codes you saved.',
  passkey: 'Use your passkey to continue.',
  'security-key': 'Insert and tap your security key.',
  sso: 'Sign in with your linked account to continue.',
}

/**
 * Keyring's `challenge` page, the next step of signing in, and its
 * `confirm` page, a step-up before a change (see `confirm.tsx`). Both get
 * the same props: the factor to verify now, and the alternatives.
 */
export default function Challenge(props: ChallengeProps) {
  const challenge = useChallenge(props, factors)
  const [showAlternatives, setShowAlternatives] = useState(false)
  const Factor = challenge.Component ?? fallback(challenge)
  // Errors on a field no factor component shows, such as `authenticator`,
  // from this form or flashed on a redirect here.
  const { errors } = usePage().props
  const others = Object.entries({ ...errors, ...challenge.form.errors })
    .filter(([field]) => !factorFields.includes(field))
    .map(([, message]) => message)
  const hint = props.authenticator.hint ? ` It goes to ${props.authenticator.hint}.` : ''

  return (
    <AuthLayout
      title={props.purpose === 'login' ? 'Verify it’s you' : 'Confirm it’s you'}
      description={`${props.purpose === 'confirm' ? 'This needs a recent check that it’s really you. ' : ''}${prompts[props.factor] ?? 'Use one of your sign-in methods to continue.'}${hint}`}
    >
      <div className="grid gap-6">
        <Factor key={`${props.factor}:${props.authenticator.id}`} challenge={challenge} />

        {others.map(message => <InputError key={message} message={message} />)}

        {props.canTrustDevice && (
          <Checkbox
            label="Don't ask again on this device"
            checked={challenge.form.data.trust}
            onChange={e => challenge.form.setData('trust', e.target.checked)}
          />
        )}

        {props.authenticator.replace && (
          <p className="text-sm text-muted">You've used a recovery code. Make a new set once you're in.</p>
        )}

        {props.alternatives.length > 0 && (
          <div className="border-t pt-4 text-center text-sm">
            <button type="button" className="underline" aria-expanded={showAlternatives} onClick={() => setShowAlternatives(!showAlternatives)}>
              Try another way
            </button>

            {showAlternatives && (
              <ul className="mt-4 grid gap-2 text-left">
                {props.alternatives.map(option => (
                  <li key={`${option.factor}:${option.id}`}>
                    <button type="button" className="w-full rounded-md border px-3 py-2 text-left hover:bg-background" onClick={() => challenge.switchTo(option)}>
                      <span className="block font-medium">{option.name}</span>
                      {(option.hint || option.remaining !== undefined) && (
                        <span className="block text-xs text-muted">{option.hint ?? `${option.remaining} left`}</span>
                      )}
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>
    </AuthLayout>
  )
}
