import * as keyring from '../../js/src/index.js'
import * as headless from '../../js/src/headless.js'

// signIn() resolves once the prompt has handed off the credential. The
// headless client clears processing after the POST, even on a refusal.
function observePasskeyLogin(autofill: boolean) {
  const destinations: headless.Destination[] = []
  const states: headless.PasskeyLoginState[] = []
  let finish: (() => void) | undefined
  const login = headless.passkeyLogin(
    { autofill, navigate: to => destinations.push(to) },
    state => {
      states.push(state)
      if (!state.processing) {
        finish?.()
        finish = undefined
      }
    },
  )

  async function waitForFinish() {
    if (states.at(-1)?.processing) {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('Passkey sign-in still processing after 5s')), 5000)
        finish = () => {
          clearTimeout(timer)
          resolve()
        }
      })
    }

    return states.at(-1)
  }

  return { login, destinations, states, waitForFinish }
}

// Expose the real @keyringjs/keyring APIs on window.__keyring so Playwright
// E2E tests execute genuine browser ceremonies against a live Keyring server.
declare global {
  interface Window {
    __observePasskeyLogin: typeof observePasskeyLogin
    __keyring: typeof keyring & { headless: typeof headless }
  }
}

window.__observePasskeyLogin = observePasskeyLogin
window.__keyring = {
  ...keyring,
  headless,
}
