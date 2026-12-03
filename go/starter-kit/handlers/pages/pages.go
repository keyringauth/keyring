// Package pages holds the home page and the dashboard.
package pages

import (
	"go.laravel.com/inertia"
	"go.laravel.com/web"
)

// Welcome is the home page, for guests and users alike.
func Welcome(*web.Request) *web.Response {
	return inertia.Render("welcome", inertia.Props{"canRegister": true})
}

// Dashboard is the page a sign in goes to.
func Dashboard(*web.Request) *web.Response {
	return inertia.Render("dashboard")
}
