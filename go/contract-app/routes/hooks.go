// Package routes holds the contract app's routes.
package routes

import (
	"go.laravel.com/config"
	"go.laravel.com/routing"

	"app/hooks"
)

// Hooks adds the test hooks under /_keyring-test that contract/README.md
// specifies. They're bare routes: no session, cookies or CSRF token, so a
// hook changes nothing about the browser a test simulates.
func Hooks(route *routing.Router, _ *config.Config) {
	route.Prefix("/_keyring-test").Group(func(route *routing.Router) {
		route.Post("/users", hooks.CreateUser)
		route.Post("/totp", hooks.AddTotp)
		route.Post("/email-code", hooks.AddEmailCode)
		route.Post("/unregistered-factor", hooks.AddUnregisteredFactor)
		route.Post("/recovery-codes", hooks.AddRecoveryCodes)
		route.Post("/passkeys", hooks.AddPasskey)
		route.Post("/security-log", hooks.SecurityLog)
		route.Post("/session-records", hooks.SessionRecords)
		route.Post("/mail", hooks.Mail)
		route.Post("/password-hold", hooks.HoldPassword)
		route.Post("/support", hooks.Support)
		route.Post("/name", hooks.RenameUser)
		route.Post("/partner-token", hooks.PartnerToken)
	})
}
