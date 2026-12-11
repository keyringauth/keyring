import { Head, useForm } from '@inertiajs/react'
import { usePasskeyLogin, type LoginProps } from '@keyringjs/keyring/react'
import { KeyRound } from 'lucide-react'
import type { FormEvent } from 'react'
import InputError from '@/components/input-error'
import PasswordInput from '@/components/password-input'
import StatusMessage from '@/components/status-message'
import TextLink from '@/components/text-link'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Spinner } from '@/components/ui/spinner'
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
    <>
      <Head title="Sign in" />

      <StatusMessage status={status} className="mb-4 text-center" />

      {passkey.supported && (
        <>
          <div className="grid gap-2">
            <Button type="button" variant="outline" className="w-full" disabled={passkey.processing || form.processing} onClick={() => passkey.signIn()}>
              {passkey.processing ? <Spinner /> : <KeyRound className="h-4 w-4" />}
              {passkey.processing ? 'Signing in...' : 'Sign in with a passkey'}
            </Button>
            <InputError message={passkey.error} className="text-center" />
          </div>

          <OrSeparator label="Or continue with email" />
        </>
      )}

      <form onSubmit={submit} className="flex flex-col gap-6">
        <div className="grid gap-6">
          <div className="grid gap-2">
            <Label htmlFor="email">Email address</Label>
            <Input
              id="email"
              type="email"
              name="email"
              required
              autoComplete="username webauthn"
              placeholder="email@example.com"
              value={form.data.email}
              onChange={e => form.setData('email', e.target.value)}
            />
            <InputError message={error('email')} />
          </div>

          <div className="grid gap-2">
            <div className="flex items-center">
              <Label htmlFor="password">Password</Label>
              {canResetPassword && (
                <TextLink href="/forgot-password" className="ml-auto text-sm">
                  Forgot your password?
                </TextLink>
              )}
            </div>
            <PasswordInput
              id="password"
              name="password"
              required
              autoComplete="current-password"
              placeholder="Password"
              value={form.data.password}
              onChange={e => form.setData('password', e.target.value)}
            />
            <InputError message={error('password')} />
          </div>

          <div className="flex items-center space-x-3">
            <Checkbox
              id="remember"
              name="remember"
              checked={form.data.remember}
              onCheckedChange={checked => form.setData('remember', checked === true)}
            />
            <Label htmlFor="remember">Remember me</Label>
          </div>

          <Button type="submit" className="mt-4 w-full" disabled={form.processing || passkey.processing}>
            {form.processing && <Spinner />}
            Sign in
          </Button>
        </div>

        {providers.length > 0 && (
          <div className="grid gap-2">
            {providers.map(provider => (
              // The browser leaves for the provider, so a plain link.
              <Button key={provider.name} variant="outline" className="w-full" asChild>
                <a href={`${provider.url}${form.data.remember ? `${provider.url.includes('?') ? '&' : '?'}remember=1` : ''}`}>Sign in with {provider.label}</a>
              </Button>
            ))}
          </div>
        )}

        {canRegister && (
          <div className="text-center text-sm text-muted-foreground">
            Don't have an account?{' '}
            <TextLink href="/register">
              Sign up
            </TextLink>
          </div>
        )}
      </form>
    </>
  )
}

Login.layout = {
  title: 'Sign in to your account',
  description: 'Enter your email and password below to sign in, or use a passkey',
}

function OrSeparator({ label }: { label: string }) {
  return (
    <div className="relative my-6">
      <div className="absolute inset-0 flex items-center">
        <Separator className="w-full" />
      </div>
      <div className="relative flex justify-center text-xs uppercase">
        <span className="bg-background px-2 text-muted-foreground">{label}</span>
      </div>
    </div>
  )
}
