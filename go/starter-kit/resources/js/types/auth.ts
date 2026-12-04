/** The signed-in user, as `User.Shared()` in models/user.go gives it. */
export type User = {
  id: number
  name: string
  email: string
  /** Optional: the starter kit does not share it by default, so the avatar shows initials. */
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
