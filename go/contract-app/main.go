// The Go contract app: Keyring for Go served over HTTP for the suite in
// contract/, set up as contract/README.md says, plus the test hooks under
// /_keyring-test. contract/bin/run-go builds and starts it.
//
// It reads, besides Laravel's own variables such as APP_KEY and
// SERVER_PORT:
//
//   - KEYRING_CONTRACT_DATABASE: the SQLite file it keeps everything in.
//     `keyring-contract-app migrate --force` creates its tables.
//   - KEYRING_CONTRACT_URL: its APP_URL, the base of the URLs in its
//     answers.
//
// It reads no .env file: the runner sets everything in the environment.
package main

import (
	laravel "go.laravel.com"

	"app/bootstrap"
)

func main() {
	laravel.Run(bootstrap.Options())
}
