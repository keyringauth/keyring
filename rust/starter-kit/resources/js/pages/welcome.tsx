import { Head, Link, usePage } from '@inertiajs/react'
import { buttonClasses } from '@/components/ui/button'

export default function Welcome({ canRegister }: { canRegister: boolean }) {
  const { name, auth } = usePage().props

  return (
    <div className="flex min-h-svh flex-col items-center justify-center gap-8 p-6 text-center">
      <Head title="Welcome" />

      <div className="space-y-3">
        <h1 className="text-3xl font-semibold">{name}</h1>
        <p className="max-w-md text-muted">
          Laravel for Rust, Inertia and React, signing in with Keyring: passwords, passkeys,
          authenticator apps, security keys and recovery codes.
        </p>
      </div>

      <div className="flex gap-3">
        {auth.user ? (
          <Link href="/dashboard" className={buttonClasses()}>Dashboard</Link>
        ) : (
          <>
            <Link href="/login" className={buttonClasses()}>Sign in</Link>
            {canRegister && <Link href="/register" className={buttonClasses('secondary')}>Register</Link>}
          </>
        )}
      </div>
    </div>
  )
}
