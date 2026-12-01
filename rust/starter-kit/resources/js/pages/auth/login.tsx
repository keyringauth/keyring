import { useForm } from '@inertiajs/react'
import { usePasskeyLogin, type LoginProps } from '@keyringjs/keyring/react'
import type { FormEvent } from 'react'
import StatusMessage from '@/components/status-message'
import TextLink from '@/components/text-link'
import { Button } from '@/components/ui/button'
import { Checkbox, Field, InputError } from '@/components/ui/input'
import AuthLayout from '@/layouts/auth-layout'
import { useFieldErrors } from '@/lib/errors'

/**
 * Keyring's `login` page. A password posts to `POST /login`; a passkey signs
 * in without a username, from the button or the email field's autofill.
 */
export default function Login({ canResetPassword, canRegister, status, providers }: LoginProps) {
  const form = useForm({ email: '', password: '', remember: false })
  const passkey = usePasskeyLogin({ autofill: true, remember: () => form.data.remember })
  // An expired or refused sign in comes back here with its error on
  // `email`, flashed rather than from this form's own submit.
  const error = useFieldErrors(form.errors)

  function submit(event: FormEvent) {
    event.preventDefault()
    form.post('/login', { onFinish: () => form.reset('password') })
  }

  return (
    <AuthLayout title="Sign in" description="Enter your email and password, or use a passkey.">
      <div className="grid gap-6">
        <StatusMessage status={status} />

        <form onSubmit={submit} className="grid gap-4">
          <Field
            id="email"
            label="Email address"
            type="email"
            required
            autoFocus
            autoComplete="username webauthn"
            value={form.data.email}
            onChange={e => form.setData('email', e.target.value)}
            error={error('email')}
          />

          <div className="grid gap-1">
            <Field
              id="password"
              label="Password"
              type="password"
              required
              autoComplete="current-password"
              value={form.data.password}
              onChange={e => form.setData('password', e.target.value)}
              error={error('password')}
            />
            {canResetPassword && (
              <TextLink href="/forgot-password" className="justify-self-end text-sm">Forgot your password?</TextLink>
            )}
          </div>

          <Checkbox
            label="Remember me"
            name="remember"
            checked={form.data.remember}
            onChange={e => form.setData('remember', e.target.checked)}
          />

          <Button type="submit" disabled={form.processing}>Sign in</Button>
        </form>

        {passkey.supported && (
          <div className="grid gap-2">
            <Button variant="secondary" disabled={passkey.processing} onClick={() => passkey.signIn()}>
              Sign in with a passkey
            </Button>
            <InputError message={passkey.error} />
          </div>
        )}

        {providers.length > 0 && (
          <div className="grid gap-2">
            {providers.map(provider => (
              // The browser leaves for the provider, so a plain link.
              <a key={provider.name} href={`${provider.url}${form.data.remember ? '?remember=1' : ''}`} className="rounded-md border px-4 py-2 text-center text-sm hover:bg-background">
                Sign in with {provider.label}
              </a>
            ))}
          </div>
        )}

        {canRegister && (
          <p className="text-center text-sm text-muted">
            Don't have an account? <TextLink href="/register">Register</TextLink>
          </p>
        )}
      </div>
    </AuthLayout>
  )
}
