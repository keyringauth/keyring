import { router } from '@inertiajs/core'
import { passkeyLoginWith, type PasskeyLoginOptions, type PasskeyLoginState } from './challenge.js'
import { isCsrfMismatch } from './http.js'
import { routes } from './routes.js'
import type { AuthenticatorSummary, ChallengeProps } from './types.js'

// The framework-free half of the challenge page and passkey sign in. The
// Vue and React bindings only add state on top. What doesn't post with
// Inertia's router is in challenge.js, shared with the headless bindings.
export { challengeFields, errorMessage, keyCredential, keyPrompt, type PasskeyLoginOptions, type PasskeyLoginState } from './challenge.js'

// These two need no Inertia, so the main entry point has them too.
export { passkeyCredential } from './login.js'
export { isLastLoginMethod, lastLoginMethod, type LastLoginMethodOptions } from './last-login-method.js'
export { isAbort } from './webauthn.js'

/** Show another of the user's authenticators ("try another way"). */
export function switchTo(props: ChallengeProps, option: AuthenticatorSummary): void {
  router.get(routes.challenge(props.purpose, option.factor), option.id ? { authenticator: option.id } : {})
}

/** Send a code, for factors that send one. */
export function sendCode(props: ChallengeProps): void {
  router.post(routes.send(props.purpose, props.factor), { authenticator: props.authenticator.id }, { preserveScroll: true })
}

/** Sign in with a credential from passkeyCredential(). */
export function signInWith(factor: string, credential: Record<string, any>, remember: boolean, callbacks: { onError: (message: string | null, retry?: boolean) => void, onFinish: () => void }): void {
  router.post(routes.loginWith(factor), { credential, remember }, {
    onError: (errors) => {
      const first = Object.values(errors)[0]
      callbacks.onError(Array.isArray(first) ? first[0] ?? null : first ?? null)
    },
    onHttpException: (response) => {
      if (isCsrfMismatch(response)) {
        callbacks.onError('Your session expired. Refresh the page and try again.', false)
      } else if (response.status === 429) {
        callbacks.onError('Too many sign-in attempts. Please wait and try again.', false)
      } else {
        callbacks.onError('Sign-in failed. Please try again.')
      }

      return false
    },
    onNetworkError: () => callbacks.onError('Could not reach the server. Please try again.'),
    onCancel: () => callbacks.onError(null),
    // Inertia calls this after onError too.
    onFinish: callbacks.onFinish,
  })
}

/**
 * A usernameless passkey sign in, without the framework: the Vue and React
 * hooks only keep its state. The newest request owns the state. Autofill
 * gives up quietly, and is offered again after a passkey picked from it is
 * refused, and when the page gets focus back after it failed because the
 * page wasn't being looked at. Once the button is used, it isn't offered
 * again until start() or a bfcache restore, as in Laravel's passkeys
 * package. Call start() once mounted and stop() when unmounting.
 */
export function passkeyLogin(options: PasskeyLoginOptions, onChange: (state: PasskeyLoginState) => void) {
  return passkeyLoginWith(signInWith, options, onChange)
}
