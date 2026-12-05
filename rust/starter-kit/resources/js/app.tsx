import { createInertiaApp } from '@inertiajs/react'
import type { ComponentType } from 'react'
import { TooltipProvider } from '@/components/ui/tooltip'
import { initializeTheme } from '@/hooks/use-appearance'
import AppLayout from '@/layouts/app-layout'
import AuthLayout from '@/layouts/auth-layout'
import SettingsLayout from '@/layouts/settings/layout'

const appName = import.meta.env.VITE_APP_NAME || 'Laravel'

// Keyring's pages are `auth/login`, `auth/challenge` and so on, so they're
// found here like any other: resources/js/pages/auth/login.tsx.
const pages = import.meta.glob<{ default: ComponentType }>('./pages/**/*.tsx')

void createInertiaApp({
  title: title => (title ? `${title} - ${appName}` : appName),
  resolve: name => {
    const page = pages[`./pages/${name}.tsx`]

    if (!page) {
      throw new Error(`There's no page at resources/js/pages/${name}.tsx.`)
    }

    return page().then(module => module.default)
  },
  layout: name => {
    switch (true) {
      case name === 'welcome':
        return null
      case name.startsWith('auth/'):
        return AuthLayout
      case name.startsWith('settings/'):
        return [AppLayout, SettingsLayout]
      default:
        return AppLayout
    }
  },
  strictMode: true,
  withApp(app) {
    return <TooltipProvider delayDuration={0}>{app}</TooltipProvider>
  },
  progress: {
    color: '#4B5563',
  },
})

// This will set light / dark mode on load...
initializeTheme()
