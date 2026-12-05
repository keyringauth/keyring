import { Head } from '@inertiajs/react'
import AppearanceTabs from '@/components/appearance-tabs'
import Heading from '@/components/heading'

/**
 * Light, dark, or the system's. The choice is kept in the browser, in
 * local storage and the `appearance` cookie, which the root view reads so
 * the page doesn't flash light first.
 */
export default function Appearance() {
  return (
    <>
      <Head title="Appearance settings" />

      <h1 className="sr-only">Appearance settings</h1>

      <div className="space-y-6">
        <Heading variant="small" title="Appearance settings" description="Update the appearance settings for your account" />
        <AppearanceTabs />
      </div>
    </>
  )
}

Appearance.layout = {
  breadcrumbs: [
    {
      title: 'Appearance settings',
      href: '/settings/appearance',
    },
  ],
}
