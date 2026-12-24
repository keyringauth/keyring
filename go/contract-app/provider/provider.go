// Package provider swaps the contract app's identity provider per request
// when X-Keyring-Test-Provider asks for one, without mutating shared config.
package provider

import (
	"context"
	"slices"

	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// Header is the header that picks the provider for the request.
const Header = "X-Keyring-Test-Provider"

type modeKey struct{}

// Other puts the request's X-Keyring-Test-Provider header in the context so
// [For] returns the matching providers for that request alone.
type Other struct{}

// Handle stores the requested provider mode on the request's context.
func (Other) Handle(r *web.Request, next web.Next) *web.Response {
	if mode := r.Header.Get(Header); mode != "" {
		r = r.WithContext(context.WithValue(r.Context(), modeKey{}, mode))
	}

	return next(r)
}

// For returns a ProvidersFor callback that adapts defaults according to the
// request's X-Keyring-Test-Provider header: "never" sets contract's
// freshness to SSONever, "gone" replaces it with a provider on another issuer,
// and "renamed" renames it to "renamed".
func For(defaults []keyring.SSOProvider) func(context.Context) []keyring.SSOProvider {
	base := slices.Clone(defaults)

	return func(ctx context.Context) []keyring.SSOProvider {
		mode, _ := ctx.Value(modeKey{}).(string)
		if mode == "" || len(base) == 0 {
			return base
		}

		contract := base[0]
		switch mode {
		case "never":
			contract.Freshness = keyring.SSONever

			return []keyring.SSOProvider{contract}
		case "gone":
			another := contract
			another.Name = "another"
			another.Issuer = "https://another.example"

			return []keyring.SSOProvider{another}
		case "renamed":
			renamed := contract
			renamed.Name = "renamed"

			return []keyring.SSOProvider{renamed}
		}

		return base
	}
}
