/** The signed-in user, as `User::shared()` in src/users.rs gives it. */
export type User = {
  id: number
  name: string
  email: string
  /** Optional: `User::shared()` leaves it out, so the avatar shows initials. */
  avatar?: string
  emailVerified: boolean
  [key: string]: unknown
}

export type Auth = {
  user: User | null
}

/**
 * An entry in the security log worth asking the user about, which Keyring
 * flashes after a sign in.
 */
export type KeyringAlert = {
  type: string
  factor?: string | null
  at: string
  ip?: string | null
}
