import { Head, useForm } from '@inertiajs/react'
import { routes, usePasskeyLogin, type LoginProps } from '@keyringjs/keyring/react'
import { KeyRound } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import CodeInput from '@/components/code-input'
import InputError from '@/components/input-error'
import PasswordInput from '@/components/password-input'
import StatusMessage from '@/components/status-message'
import TextLink from '@/components/text-link'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Spinner } from '@/components/ui/spinner'
import { useFieldErrors } from '@/lib/errors'

/**
 * Keyring's `login` page. A password posts to `POST /login` while the
 * password factor is on (`canSignInWithPassword`); with emailed codes
 * signing in (`emailSignIn`), the address is sent a code to type here. A
 * passkey signs in without a username, from the button or the email
 * field's autofill. With the last login method remembered, the method this
 * browser last signed in with is marked "Last used".
 */
export default function Login({ canResetPassword, canRegister, canSignInWithPassword, emailSignIn, status, providers, lastLoginMethod }: LoginProps) {
  const form = useForm({ email: '', password: '', remember: false, code: '' })
  const passkey = usePasskeyLogin({ autofill: true, remember: () => form.data.remember })
  // An expired or refused sign in comes back here with its error on
  // `email`, flashed rather than from this form's own submit.
  const error = useFieldErrors(form.errors)
  // Once a code is sent, the page asks for it; "Start again" goes back
  // to the address and the other ways in, to send another.
  const [startOver, setStartOver] = useState(false)
  // Which of the address form's buttons is in flight, for its spinner.
  const [sendingCode, setSendingCode] = useState(false)
  const typingCode = emailSignIn?.sent === true && !startOver
  const usesEmail = canSignInWithPassword || emailSignIn !== null
  const lastUsed = (method: string) => lastLoginMethod === method

  function submit(event: FormEvent) {
    event.preventDefault()

    if (canSignInWithPassword) {
      form.transform(({ email, password, remember }) => ({ email, password, remember }))
      form.post(routes.login, { onFinish: () => form.reset('password') })
    } else {
      sendCode()
    }
  }

  // The answer is the same for any address: back to this page, with the
  // `code-sent` status and `emailSignIn.sent`.
  function sendCode() {
    setSendingCode(true)
    form.transform(({ email }) => ({ email }))
    form.post(routes.emailSignInSend(), { onSuccess: () => setStartOver(false), onFinish: () => setSendingCode(false) })
  }

  function submitCode(event: FormEvent) {
    event.preventDefault()
    // A pasted code keeps its spaces ("0369 2387"), so they're dropped here.
    form.transform(({ code, remember }) => ({ code: code.replace(/\s+/g, ''), remember }))
    form.post(routes.emailSignIn(), { onFinish: () => form.reset('code') })
  }

  const remember = (
    <div className="flex items-center space-x-3">
      <Checkbox
        id="remember"
        name="remember"
        checked={form.data.remember}
        onCheckedChange={checked => form.setData('remember', checked === true)}
      />
      <Label htmlFor="remember">Remember me</Label>
    </div>
  )

  return (
    <>
      <Head title="Sign in" />

      <StatusMessage status={status} className="mb-4 text-center" />

      {passkey.supported && !typingCode && (
        <>
          <div className="grid gap-2">
            <Button type="button" variant="outline" className="w-full" disabled={passkey.processing || form.processing} onClick={() => passkey.signIn()}>
              {passkey.processing ? <Spinner /> : <KeyRound className="h-4 w-4" />}
              {passkey.processing ? 'Signing in...' : 'Sign in with a passkey'}
              {lastUsed('passkey') && <LastUsed />}
            </Button>
            <InputError message={passkey.error} className="text-center" />
          </div>

          {(usesEmail || providers.length > 0) && <OrSeparator label={usesEmail ? 'Or continue with email' : 'Or continue with'} />}
        </>
      )}

      {typingCode && emailSignIn ? (
        <form onSubmit={submitCode} className="flex flex-col gap-6">
          <div className="grid gap-6">
            <div className="flex flex-col items-center justify-center space-y-3 text-center">
              <p className="text-sm text-muted-foreground">Enter the code we emailed you.</p>
              <CodeInput
                id="code"
                length={emailSignIn.length}
                value={form.data.code}
                onChange={value => form.setData('code', value)}
                disabled={form.processing}
                autoFocus
                aria-label="Code from the email"
              />
              <InputError message={error('code')} />
            </div>

            {remember}

            <Button type="submit" className="mt-4 w-full" disabled={form.processing || passkey.processing || form.data.code.replace(/\s+/g, '').length < emailSignIn.length}>
              {form.processing && <Spinner />}
              Sign in
            </Button>
          </div>

          <div className="text-center text-sm text-muted-foreground">
            <span>Didn’t get it, or want another way in? </span>
            <button
              type="button"
              className="cursor-pointer text-foreground underline decoration-neutral-300 underline-offset-4 transition-colors duration-300 ease-out hover:decoration-current! dark:decoration-neutral-500"
              onClick={() => setStartOver(true)}
            >
              Start again
            </button>
          </div>
        </form>
      ) : (
        <form onSubmit={submit} className="flex flex-col gap-6">
          <div className="grid gap-6">
            {usesEmail && (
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
            )}

            {canSignInWithPassword && (
              <div className="grid gap-2">
                <div className="flex items-center gap-2">
                  <Label htmlFor="password">Password</Label>
                  {lastUsed('password') && <LastUsed />}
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
            )}

            {remember}

            {usesEmail && (
              <div className="mt-4 grid gap-2">
                {canSignInWithPassword && (
                  <Button type="submit" className="w-full" disabled={form.processing || passkey.processing}>
                    {form.processing && !sendingCode && <Spinner />}
                    Sign in
                  </Button>
                )}
                {emailSignIn && (
                  // With a password too, this button sends the code and
                  // Enter signs in with the password.
                  <Button
                    type={canSignInWithPassword ? 'button' : 'submit'}
                    variant={canSignInWithPassword ? 'outline' : 'default'}
                    className="w-full"
                    disabled={form.processing || passkey.processing}
                    onClick={canSignInWithPassword ? sendCode : undefined}
                  >
                    {form.processing && sendingCode && <Spinner />}
                    Email me a sign-in code
                    {lastUsed('email-code') && <LastUsed />}
                  </Button>
                )}
                {/* A step that refuses after a right code comes back here, with its error on `code`. Starting again leaves an old wrong-code error behind, so it's hidden then. */}
                {!startOver && <InputError message={error('code')} className="text-center" />}
              </div>
            )}
          </div>

          {providers.length > 0 && (
            <div className="grid gap-2">
              {providers.map(provider => (
                // The browser leaves for the provider, so a plain link.
                <Button key={provider.name} variant="outline" className="w-full" asChild>
                  <a href={`${provider.url}${form.data.remember ? `${provider.url.includes('?') ? '&' : '?'}remember=1` : ''}`}>
                    Sign in with {provider.label}
                    {lastUsed(`sso:${provider.name}`) && <LastUsed />}
                  </a>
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
      )}
    </>
  )
}

Login.layout = ({ canSignInWithPassword, emailSignIn }: LoginProps) => ({
  title: 'Sign in to your account',
  description: canSignInWithPassword
    ? 'Enter your email and password below to sign in, or use a passkey'
    : emailSignIn
      ? 'Enter your email below and we’ll send you a code to sign in, or use a passkey'
      : 'Sign in with a passkey',
})

/** The method this browser last signed in with, from `lastLoginMethod`. */
function LastUsed() {
  return <Badge variant="secondary" className="ml-1">Last used</Badge>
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
