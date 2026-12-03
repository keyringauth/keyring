import { usePage } from '@inertiajs/react'
import StatusMessage from '@/components/status-message'
import TextLink from '@/components/text-link'
import AppLayout from '@/layouts/app-layout'

export default function Dashboard() {
  const { auth } = usePage().props

  return (
    <AppLayout title="Dashboard">
      <div className="space-y-4">
        <StatusMessage />
        <h1 className="text-2xl font-semibold">Dashboard</h1>
        <p className="text-muted">
          You're signed in as {auth.user?.email}. Manage how you sign in, such as passkeys and authenticator apps, in{' '}
          <TextLink href="/settings/security">your sign-in methods</TextLink>.
        </p>
      </div>
    </AppLayout>
  )
}
