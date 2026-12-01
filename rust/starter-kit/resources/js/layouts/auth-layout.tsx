import { Head, Link, usePage } from '@inertiajs/react'
import type { ReactNode } from 'react'

/** A centred card, for Keyring's pages: signing in, registering, the challenge... */
export default function AuthLayout({ title, description, children }: { title: string, description?: ReactNode, children: ReactNode }) {
  const { name } = usePage().props

  return (
    <div className="flex min-h-svh flex-col items-center justify-center gap-6 p-6">
      <Head title={title} />

      <Link href="/" className="text-sm font-semibold">{name}</Link>

      <main className="w-full max-w-sm rounded-xl border bg-card p-6 shadow-sm sm:p-8">
        <header className="mb-6 space-y-1.5 text-center">
          <h1 className="text-xl font-semibold">{title}</h1>
          {description && <p className="text-sm text-muted">{description}</p>}
        </header>

        {children}
      </main>
    </div>
  )
}
