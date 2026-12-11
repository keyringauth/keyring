import * as keyring from '../../js/src/index.js'
import * as headless from '../../js/src/headless.js'

// Expose the real @keyringjs/keyring APIs on window.__keyring so Playwright
// E2E tests execute genuine browser ceremonies against a live Keyring server.
declare global {
  interface Window {
    __keyring: typeof keyring & { headless: typeof headless }
  }
}

window.__keyring = {
  ...keyring,
  headless,
}
