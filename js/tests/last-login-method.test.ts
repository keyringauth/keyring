import { afterEach, describe, expect, test } from 'bun:test'
import { isLastLoginMethod, lastLoginMethod } from '../src/last-login-method'
import { standIn } from './browser'

let restore = () => {}

/** A page whose cookies are these, as `document.cookie` gives them. */
function withCookies(cookie: string) {
  restore = standIn({ document: { cookie } })
}

afterEach(() => restore())

describe('lastLoginMethod', () => {
  test('reads the cookie, decoded', () => {
    withCookies('XSRF-TOKEN=abc; last_login_method=sso%3Agoogle')

    expect(lastLoginMethod()).toBe('sso:google')
  })

  test('reads it under the __Host- and __Secure- prefixes too', () => {
    withCookies('__Host-last_login_method=passkey')
    expect(lastLoginMethod()).toBe('passkey')

    restore()
    withCookies('__Secure-last_login_method=password')
    expect(lastLoginMethod()).toBe('password')
  })

  test('prefers the prefixed cookie over one left from before HTTPS', () => {
    withCookies('last_login_method=password; __Host-last_login_method=passkey')

    expect(lastLoginMethod()).toBe('passkey')
  })

  test('reads a cookie the app named itself', () => {
    withCookies('last_login_method=password; signed_in_with=passkey')

    expect(lastLoginMethod({ cookie: 'signed_in_with' })).toBe('passkey')
  })

  test('reads the first of several names the app gave that the browser holds', () => {
    withCookies('signed_in_with=password; __Host-signed_in_with=passkey')

    expect(lastLoginMethod({ cookie: ['__Host-signed_in_with', 'signed_in_with'] })).toBe('passkey')

    restore()
    withCookies('signed_in_with=password')

    expect(lastLoginMethod({ cookie: ['__Host-signed_in_with', 'signed_in_with'] })).toBe('password')
    expect(isLastLoginMethod('password', { cookie: ['__Host-signed_in_with', 'signed_in_with'] })).toBe(true)
  })

  test('reads the key of a factor of the app\'s own, whatever letters it uses', () => {
    for (const key of ['magic_link', 'MagicLink', 'magic.link']) {
      restore()
      withCookies(`last_login_method=${key}`)

      expect(lastLoginMethod()).toBe(key)
    }
  })

  test('skips a cookie without a name or value instead of reading it as one', () => {
    withCookies('mx')

    expect(lastLoginMethod({ cookie: 'm' })).toBeNull()
  })

  test('takes the first of two cookies with the same name, as the browser sends the closest one first', () => {
    withCookies('last_login_method=passkey; last_login_method=password')

    expect(lastLoginMethod()).toBe('passkey')
  })

  test('on an HTTPS page, reads only the prefixed names, never the plain one another subdomain could set', () => {
    restore = standIn({ document: { cookie: 'last_login_method=passkey' }, location: { protocol: 'https:' } })
    expect(lastLoginMethod()).toBeNull()

    restore()
    restore = standIn({ document: { cookie: 'last_login_method=passkey; __Secure-last_login_method=password' }, location: { protocol: 'https:' } })
    expect(lastLoginMethod()).toBe('password')
  })

  test('is null for a value no sign-in method could have', () => {
    for (const value of ['%3Cscript%3E', 'sso%3A', 'sso%3Agoo%20gle', 'pass%20word', 'a%3Ab%3Ac', '__proto__', 'constructor', 'prototype', 'sso%3A__proto__', 'sso%3Aconstructor', 'magic..link', '..']) {
      restore()
      withCookies(`last_login_method=${value}`)

      expect(lastLoginMethod()).toBeNull()
    }
  })

  test('is null without the cookie, with a broken one, or without a page', () => {
    withCookies('XSRF-TOKEN=abc')
    expect(lastLoginMethod()).toBeNull()

    restore()
    withCookies('last_login_method=%E0%A4%A')
    expect(lastLoginMethod()).toBeNull()

    restore()
    withCookies('last_login_method=')
    expect(lastLoginMethod()).toBeNull()

    restore()
    restore = standIn({ document: undefined })
    expect(lastLoginMethod()).toBeNull()
  })
})

describe('isLastLoginMethod', () => {
  test('says whether the method was the last one used', () => {
    withCookies('last_login_method=sso%3Agoogle')

    expect(isLastLoginMethod('sso:google')).toBe(true)
    expect(isLastLoginMethod('passkey')).toBe(false)
  })
})

test('every entry point has the helpers', async () => {
  for (const entry of ['index', 'inertia', 'headless']) {
    const module = await import(`../src/${entry}`)

    expect(module.lastLoginMethod).toBe(lastLoginMethod)
    expect(module.isLastLoginMethod).toBe(isLastLoginMethod)
  }
})
