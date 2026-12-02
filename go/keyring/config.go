package keyring

import "go.laravel.com/config"

// Config is Keyring's settings, with the defaults of the PHP package's
// config/keyring.php. Keyring reads them from the environment at the top of
// Register, then the functions passed to [New] change them:
//
//	keyring.New[models.User](func(cfg *keyring.Config) {
//		cfg.Prefix = "/account"
//	})
type Config struct {
	// Routes is whether Keyring adds its routes to the web group. Turn it
	// off to place them yourself with [Keyring.Routes], as the PHP
	// package's Keyring::routes() does.
	Routes bool
	// Prefix is the path Keyring's routes are under, such as /account for
	// /account/login. It starts empty, for none.
	Prefix string
	// Pages is whether Keyring renders its pages. Turn it off when every
	// page is in a frontend Laravel doesn't serve: a request for a page
	// that doesn't ask for JSON is then a 404. A JSON request still gets
	// the page's name and props.
	Pages bool
}

// configFromEnv returns Keyring's settings as the PHP package's config
// starts them. None of the settings Keyring has so far is read from the
// environment, where the PHP package's aren't either.
func configFromEnv(_ *config.Env) Config {
	return Config{
		Routes: true,
		Prefix: "",
		Pages:  true,
	}
}
