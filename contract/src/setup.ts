import { setDefaultTimeout } from 'bun:test'
import { baseUrl } from './config'

// Every test talks to a real server, and a refused sign in takes at least
// the server's timebox (half a second in Keyring's default config).
setDefaultTimeout(30_000)

// Fails the run at once, rather than in every test, without a server.
baseUrl()
