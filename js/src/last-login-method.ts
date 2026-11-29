const names = ['__Host-last_login_method', '__Secure-last_login_method', 'last_login_method']

/** A factor key, optionally followed by ":" and a provider's name. */
const shape = /^[A-Za-z0-9_.-]+(:[A-Za-z0-9_-]+)?$/

/**
 * Where to find the last login method: the cookie's name, when the app set
 * `last_login_method.cookie` to one of its own. Several names are read in
 * the order given, for a name that differs between environments, such as
 * one prefixed with `__Host-` only over HTTPS.
 */
export interface LastLoginMethodOptions {
  cookie?: string | string[]
}

/**
 * The method this browser last signed in with, such as `passkey` or
 * `sso:google`, read from the cookie, for a "Last used" hint. The value is
 * only checked to look like a method's name, so compare it and never render
 * it as HTML. Null when there's none, when the cookie is httpOnly, or when
 * there's no page to read it from.
 */
export function lastLoginMethod(options: LastLoginMethodOptions = {}): string | null {
  if (typeof document === 'undefined' || !document) {
    return null
  }

  const cookies = new Map<string, string>()

  for (const pair of document.cookie.split(';')) {
    const at = pair.indexOf('=')
    const name = pair.slice(0, at).trim()

    if (at > 0 && !cookies.has(name)) {
      cookies.set(name, pair.slice(at + 1))
    }
  }

  for (const name of options.cookie ? [options.cookie].flat() : names) {
    const value = cookies.get(name)

    if (value) {
      try {
        const method = decodeURIComponent(value)

        return shape.test(method) ? method : null
      } catch {
        return null
      }
    }
  }

  return null
}

/** Whether `method` is the one this browser last signed in with. */
export function isLastLoginMethod(method: string, options: LastLoginMethodOptions = {}): boolean {
  return lastLoginMethod(options) === method
}
