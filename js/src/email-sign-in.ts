import { json } from './http.js'
import { routes } from './routes.js'
import type { SignInLinkProps } from './types.js'

/**
 * What signing in answers: signed in, with where to go and any "was this
 * you?" alerts, or a 202 challenge when the policy wants a second factor.
 */
export interface SignInAnswer {
  status: 'authenticated' | 'challenge'
  redirect: string
  page?: string
  alerts?: Record<string, any>[]
}

/**
 * Ask for a code to sign in with, sent to the address
 * (`EmailCode::asSignIn()`). The answer is the same whether or not the
 * address has an account, so say "check your inbox" either way. A fourth
 * ask for one address within ten minutes throws a KeyringRequestError with
 * status 429, with the error on the field, and so does one past the
 * `keyring` limiter's six a minute from one IP address, a budget shared with
 * Keyring's other guest forms (registration, password resets), whichever
 * addresses it names.
 *
 * The address goes in the username field the server reads (`email` unless
 * you changed `keyring.username`); name yours with `field`.
 */
export function requestSignInCode(address: string, options: { field?: string } = {}): Promise<{ status: 'code-sent', message: string }> {
  return json('POST', routes.emailSignInSend(), { [options.field ?? 'email']: address })
}

/**
 * Sign in with the code from the email, in the browser that asked for it.
 * A wrong code throws a KeyringRequestError with an error on `code`; one
 * that ran out of guesses or time throws with `reason` `too_many_codes` or
 * `expired`, and the user asks for a new code.
 */
export function signInWithCode(code: string, options: { remember?: boolean, trust?: boolean } = {}): Promise<SignInAnswer> {
  return json('POST', routes.emailSignIn(), { code, ...options })
}

/**
 * The sign-in link page's button: post the code the page holds to where it
 * says, which only works in the browser that asked for it (`sameBrowser`).
 * Anywhere else there's nothing to post, so the promise rejects with a
 * TypeError: show the page's "type the code where you started" message
 * instead. The URL must be a path on this site, as Keyring gives it, so the
 * code is never sent anywhere else.
 */
export async function followSignInLink(props: SignInLinkProps): Promise<SignInAnswer> {
  if (!props.sameBrowser || props.code === null || props.url === null) {
    throw new TypeError('This sign-in link only works in the browser where signing in started.')
  }

  if (!isPathOnThisSite(props.url)) {
    throw new TypeError(`Keyring won't post a sign-in code to [${props.url}], which isn't a path on this site.`)
  }

  return await json('POST', props.url, { code: props.code })
}

/**
 * Whether the URL is a path, read the way the browser will read it: URL
 * parsing drops tabs and newlines, so "/\t/elsewhere.example" is
 * "//elsewhere.example" to a browser. A path lands on whatever origin it's
 * resolved against, and anything with a control character is refused.
 */
function isPathOnThisSite(url: string): boolean {
  if (!url.startsWith('/') || /[\u0000-\u001F\u007F\\]/.test(url)) {
    return false
  }

  try {
    return new URL(url, 'https://one.keyring.invalid').origin === 'https://one.keyring.invalid'
      && new URL(url, 'https://two.keyring.invalid').origin === 'https://two.keyring.invalid'
  } catch {
    return false
  }
}
