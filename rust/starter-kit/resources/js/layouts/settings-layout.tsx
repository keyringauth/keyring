import { Link, usePage } from '@inertiajs/react'
import type { ReactNode } from 'react'
import AppLayout from '@/layouts/app-layout'
import { cn } from '@/lib/utils'

const navigation = [
  { href: '/settings/profile', label: 'Profile' },
  { href: '/settings/password', label: 'Password' },
  { href: '/settings/security', label: 'Sign-in methods' },
  { href: '/settings/sessions', label: 'Sessions and devices' },
]

export default function SettingsLayout({ title, children }: { title: string, children: ReactNode }) {
  const { url } = usePage()

  return (
    <AppLayout title={title}>
      <h1 className="text-2xl font-semibold">Settings</h1>

      <div className="mt-6 flex flex-col gap-8 md:flex-row">
        <nav className="flex shrink-0 flex-row gap-1 overflow-x-auto md:w-48 md:flex-col">
          {navigation.map(item => (
            <Link
              key={item.href}
              href={item.href}
              className={cn('rounded-md px-3 py-2 text-sm whitespace-nowrap hover:bg-card', url.startsWith(item.href) && 'bg-card font-medium')}
            >
              {item.label}
            </Link>
          ))}
        </nav>

        <div className="min-w-0 flex-1 space-y-10">{children}</div>
      </div>
    </AppLayout>
  )
}
