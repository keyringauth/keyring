import { setDefaultTimeout } from 'bun:test'
import { baseUrl } from './config'
import { serve } from './idp'

// Every test talks to a real server, and a refused sign in takes at least
// the server's timebox (half a second in Keyring's default config). This
// only reaches the first file bun runs, so the runners and `bun run test`
// also pass --timeout=30000, which reaches every file.
setDefaultTimeout(30_000)

// Fails the run at once, rather than in every test, without a server.
baseUrl()

// The identity provider the apps sign in with, when the runner gave it a
// port. Without one, the single sign-on tests fail and the rest run.
if (process.env.KEYRING_CONTRACT_IDP) {
  serve()
}
