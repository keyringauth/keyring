const prefixed = ['__Host-last_login_method', '__Secure-last_login_method']

/** A factor key, optionally followed by ":" and a provider's name. */
const shape = /^[A-Za-z0-9_.-]+(:[A-Za-z0-9_-]+)?$/

/** Names no method has, which would mean something else as an object's key. */
const reserved = ['__proto__', 'constructor', 'prototype']

/**
 * Whether the value looks like a method's name: the shape, no `..`, and no
 * part that's an object's own key.
 */
function looksLikeAMethod(value: string): boolean {
  return shape.test(value) && !value.includes('..') && !value.split(':').some(part => reserved.includes(part))
}

/**
 * Keyring's names for the cookie. On an HTTPS page only the prefixed ones,
 * which the server sets there: the plain name is one another subdomain, or
 * a page sent over plain HTTP, could have set.
 */
function defaultNames(): string[] {
  const secure = typeof location !== 'undefined' && location?.protocol === 'https:'

  return secure ? prefixed : [...prefixed, 'last_login_method']
}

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
 * it as HTML, an object's key or part of a URL. On an HTTPS page, the
 * cookie under its plain name isn't read. Null when there's none, when the cookie is httpOnly, or when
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

  for (const name of options.cookie ? [options.cookie].flat() : defaultNames()) {
    const value = cookies.get(name)

    if (value) {
      try {
        const method = decodeURIComponent(value)

        return looksLikeAMethod(method) ? method : null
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
