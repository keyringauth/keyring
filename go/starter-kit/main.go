// A Laravel for Go application with Inertia, React and Keyring: sign in
// with a password, a passkey, an authenticator app, recovery codes or an
// emailed code, with registration, password resets, email verification and
// changes, and settings pages for all of it.
//
// `go run .` serves it, and `go run . migrate` and the rest are its console
// commands. bootstrap/app.go sets it up, so the tests in tests/ start the
// same one.
package main

import (
	laravel "go.laravel.com"

	"app/bootstrap"
)

func main() {
	laravel.Run(bootstrap.Options())
}
