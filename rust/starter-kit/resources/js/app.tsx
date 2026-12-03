import '../css/app.css'

import { createInertiaApp } from '@inertiajs/react'
import type { ComponentType } from 'react'
import { createRoot } from 'react-dom/client'

const appName = import.meta.env.VITE_APP_NAME || 'Laravel'

// Keyring's pages are `auth/login`, `auth/challenge` and so on, so they're
// found here like any other: resources/js/pages/auth/login.tsx.
const pages = import.meta.glob<{ default: ComponentType }>('./pages/**/*.tsx')

void createInertiaApp({
  title: (title) => (title ? `${title} - ${appName}` : appName),
  resolve: (name) => {
    const page = pages[`./pages/${name}.tsx`]

    if (!page) {
      throw new Error(`There's no page at resources/js/pages/${name}.tsx.`)
    }

    return page().then(module => module.default)
  },
  setup({ el, App, props }) {
    createRoot(el).render(<App {...props} />)
  },
  progress: {
    color: '#4B5563',
  },
})
