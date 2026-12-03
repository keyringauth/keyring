import { Head, Link, usePage } from '@inertiajs/react'
import type { ReactNode } from 'react'
import SecurityAlerts from '@/components/security-alerts'
import { cn } from '@/lib/utils'

const navigation = [
  { href: '/dashboard', label: 'Dashboard' },
  { href: '/settings/profile', label: 'Settings' },
]

/** The signed-in pages: a header with the navigation and signing out. */
export default function AppLayout({ title, children }: { title: string, children: ReactNode }) {
  const { name, auth } = usePage().props
  const { url } = usePage()

  return (
    <div className="min-h-svh">
      <Head title={title} />

      <header className="border-b bg-card">
        <div className="mx-auto flex max-w-5xl items-center gap-6 px-4 py-3">
          <Link href="/dashboard" className="font-semibold">{name}</Link>

          <nav className="flex gap-4 text-sm">
            {navigation.map(item => (
              <Link
                key={item.href}
                href={item.href}
                className={cn('text-muted hover:text-foreground', url.startsWith(item.href.replace(/\/profile$/, '')) && 'text-foreground')}
              >
                {item.label}
              </Link>
            ))}
          </nav>

          <div className="ml-auto flex items-center gap-4 text-sm">
            {/* On a phone there's only room to sign out. */}
            <span className="hidden text-muted sm:inline">{auth.user?.name}</span>
            <Link href="/logout" method="post" as="button" className="whitespace-nowrap hover:underline">Sign out</Link>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-4 py-8">
        <SecurityAlerts />
        {children}
      </main>
    </div>
  )
}
