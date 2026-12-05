import { Head, usePage } from '@inertiajs/react'
import { useChallenge, type ChallengeProps } from '@keyringjs/keyring/react'
import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import InputError from '@/components/input-error'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { factors, fallback } from '@/keyring/factors'
import { factorIcon } from '@/keyring/requests'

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
  const others = [...new Set(Object.entries({ ...errors, ...challenge.form.errors })
    .filter(([field]) => !factorFields.includes(field))
    .map(([, message]) => message))]

  return (
    <>
      <Head title={props.purpose === 'login' ? 'Verify it’s you' : 'Confirm it’s you'} />

      <div className="space-y-6">
        <Factor key={`${props.factor}:${props.authenticator.id}`} challenge={challenge} />

        {others.map(message => <InputError key={message} message={message} className="text-center" />)}

        {props.canTrustDevice && (
          <div className="flex items-center space-x-3">
            <Checkbox
              id="trust"
              name="trust"
              checked={challenge.form.data.trust}
              onCheckedChange={checked => challenge.form.setData('trust', checked === true)}
            />
            <Label htmlFor="trust">Don't ask again on this device</Label>
          </div>
        )}

        {props.authenticator.replace && (
          <p className="text-sm text-muted-foreground">You've used a recovery code. Make a new set once you're in.</p>
        )}

        {props.alternatives.length > 0 && (
          <div className="space-y-4">
            <div className="text-center text-sm text-muted-foreground">
              <span>or you can </span>
              <button
                type="button"
                className="cursor-pointer text-foreground underline decoration-neutral-300 underline-offset-4 transition-colors duration-300 ease-out hover:decoration-current! dark:decoration-neutral-500"
                aria-expanded={showAlternatives}
                onClick={() => setShowAlternatives(!showAlternatives)}
              >
                try another way
              </button>
            </div>

            {showAlternatives && (
              <ul className="overflow-hidden rounded-lg border">
                {props.alternatives.map(option => {
                  const Icon = factorIcon(option.factor)

                  return (
                    <li key={`${option.factor}:${option.id}`} className="border-b last:border-b-0">
                      <button
                        type="button"
                        className="flex w-full items-center gap-3 p-3 text-left transition-colors hover:bg-muted/50"
                        onClick={() => challenge.switchTo(option)}
                      >
                        <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-muted">
                          <Icon className="size-4 text-muted-foreground" />
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-sm font-medium">{option.name}</span>
                          {(option.hint || option.remaining !== undefined) && (
                            <span className="block text-xs text-muted-foreground">{option.hint ?? `${option.remaining} left`}</span>
                          )}
                        </span>
                        <ChevronRight className="size-4 text-muted-foreground" />
                      </button>
                    </li>
                  )
                })}
              </ul>
            )}
          </div>
        )}
      </div>
    </>
  )
}

Challenge.layout = (props: ChallengeProps) => ({
  title: props.purpose === 'login' ? 'Verify it’s you' : 'Confirm it’s you',
  description: `${props.purpose === 'confirm' ? 'This needs a recent check that it’s really you. ' : ''}${prompts[props.factor] ?? 'Use one of your sign-in methods to continue.'}${props.authenticator.hint ? ` It goes to ${props.authenticator.hint}.` : ''}`,
})
