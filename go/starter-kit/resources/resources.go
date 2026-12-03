// Package resources embeds the views, so the binary carries the root view
// it renders every page in.
package resources

import (
	"embed"
	"io/fs"
)

//go:embed views
var views embed.FS

// Views are the files in resources/views, named from there: app.html is
// the view app, Inertia's root view.
var Views, _ = fs.Sub(views, "views")
