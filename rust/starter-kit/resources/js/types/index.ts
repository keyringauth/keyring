export interface User {
  id: number
  name: string
  email: string
  emailVerified: boolean
}

/**
 * What every page gets, from HandleInertiaRequests in src/inertia.rs.
 */
export interface SharedData {
  name: string
  auth: { user: User | null }
  /** The status Keyring (or the app) flashed after a change, such as "authenticator-added". */
  status: string | null
  /** That status as a sentence, when Keyring has one for it. */
  statusMessage: string | null
  /** What came with the status, such as new recovery codes or `continue`. */
  keyringResult: Record<string, any> | null
  errors: Record<string, string>
  [key: string]: unknown
}
