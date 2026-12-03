import type { SharedData } from '@/types'

declare module '@inertiajs/core' {
  export interface InertiaConfig {
    sharedPageProps: SharedData
  }
}

interface ImportMetaEnv {
  readonly VITE_APP_NAME?: string
}
