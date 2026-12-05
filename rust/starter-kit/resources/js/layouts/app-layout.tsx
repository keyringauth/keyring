import SecurityAlerts from '@/components/security-alerts'
import AppLayoutTemplate from '@/layouts/app/app-sidebar-layout'
import type { BreadcrumbItem } from '@/types'

export default function AppLayout({ breadcrumbs = [], children }: { breadcrumbs?: BreadcrumbItem[], children: React.ReactNode }) {
  return (
    <AppLayoutTemplate breadcrumbs={breadcrumbs}>
      {/* The "was this you?" alerts the last sign in flashed, above whichever page it went to. */}
      <SecurityAlerts />
      {children}
    </AppLayoutTemplate>
  )
}
