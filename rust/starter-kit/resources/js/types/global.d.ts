import type { Auth, KeyringAlert } from '@/types/auth'

declare module '@inertiajs/core' {
  export interface InertiaConfig {
    /** What every page gets, from HandleInertiaRequests in src/inertia.rs. */
    sharedPageProps: {
      name: string
      auth: Auth
      sidebarOpen: boolean
      /** The status Keyring (or the app) flashed after a change, such as "authenticator-added". */
      status: string | null
      /** That status as a sentence, when Keyring has one for it. */
      statusMessage: string | null
      /** What came with the status, such as new recovery codes or `continue`. */
      keyringResult: Record<string, any> | null
      /** The "was this you?" alerts the last sign in flashed. */
      keyringAlerts: KeyringAlert[]
      /** Whether users have passwords: Keyring's password factor, which PASSWORD_SIGN_IN turns off. */
      passwords: boolean
      errors: Record<string, string>
      [key: string]: unknown
    }
  }
}

declare global {
  interface ImportMetaEnv {
    readonly VITE_APP_NAME?: string
  }
}
