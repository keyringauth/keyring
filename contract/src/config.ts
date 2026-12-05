/**
 * Where the implementation under test is served, such as
 * "http://localhost:8765", without a trailing slash.
 */
export function baseUrl(): string {
  const url = process.env.KEYRING_CONTRACT_URL

  if (!url) {
    throw new Error('Set KEYRING_CONTRACT_URL to the contract app\'s URL, such as http://localhost:8765, or run bin/run-php.')
  }

  return url.replace(/\/+$/, '')
}

/**
 * The origin WebAuthn answers claim to come from: the page the browser
 * would be on. The server's own origin unless KEYRING_CONTRACT_ORIGIN says
 * otherwise.
 */
export function webauthnOrigin(): string {
  return process.env.KEYRING_CONTRACT_ORIGIN ?? new URL(baseUrl()).origin
}
