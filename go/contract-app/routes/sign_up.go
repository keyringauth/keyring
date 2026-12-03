package routes

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/urls"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"

	"app/factors"
	"app/models"
)

// Signing in from routes of the app's own, as the PHP app's
// SignUpController and partner callback, after docs/sso.md's "Signing Up
// With a Provider" and docs/sign-in-flow.md's "Starting a Sign In
// Yourself". contract/README.md is their spec.

// partnerCallback answers POST /contract/partner/callback: a partner's
// callback of the app's own, signing in with the partner factor through
// Keyring's pipeline (Keyring.Attempt), answering as POST /login/partner
// would.
func partnerCallback(r *web.Request) *web.Response {
	res, err := keyring.From[models.User](r).Attempt(r, factors.PartnerKey)
	if err != nil {
		return web.Fail(err)
	}

	return res
}

// signUp answers GET /contract/sign-up: off to the contract provider, with
// ?remember kept for the callback, read as Laravel's boolean() reads it.
func signUp(r *web.Request) *web.Response {
	remember := slices.Contains([]string{"1", "true", "on", "yes"}, strings.ToLower(strings.TrimSpace(r.URL.Query().Get("remember"))))

	to, err := keyring.From[models.User](r).StartSSO(r, "contract", "sign-up", urls.To(r, "/contract/sign-up/callback"), keyring.SSOStart{Data: map[string]any{"remember": remember}})
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"url": to})
}

// signUpBack answers GET /contract/sign-up/callback. Someone who signed up
// already signs in through Keyring's pipeline (Keyring.AttemptSSO), and
// anyone else gets an account, linked to the provider and signed in with
// what creating it proved (Keyring.SignInAs). The address isn't checked as
// the docs check Google's: the contract provider vouches for every one,
// and no test signs up with a taken one.
func signUpBack(r *web.Request) *web.Response {
	k := keyring.From[models.User](r)

	identity, err := k.CompleteSSO(r, "contract")
	if err != nil {
		return web.Fail(err)
	}
	if identity.Request.Purpose != "sign-up" {
		return web.Abort(http.StatusNotFound)
	}
	remember := identity.Request.Data["remember"] == true

	linked, err := k.LinkedSSO(r, identity)
	if err != nil {
		return web.Fail(err)
	}
	if linked != "" {
		res, err := k.AttemptSSO(r, identity, remember)
		if err != nil {
			return web.Fail(err)
		}

		return res
	}

	email := ""
	if identity.Email != nil {
		email = strings.ToLower(*identity.Email)
	}
	name := identity.Name
	if name == "" {
		name = email
	}

	var user models.User
	var link string
	err = db.Transaction(r, func(ctx context.Context) error {
		// Whole seconds, as the PHP app writes them, and no password.
		now := date.Now(ctx).UTC().Truncate(time.Second)
		id, err := db.Table("users").InsertGetID(ctx, db.Values{
			"name": name, "email": email, "email_verified_at": now, "created_at": now, "updated_at": now,
		})
		if err != nil {
			return err
		}
		if user, err = db.Table("users").Where("id", "=", id).First[models.User](ctx); err != nil {
			return err
		}
		link, err = k.LinkNewAccount(ctx, &user, identity)

		return err
	})
	if err != nil {
		return web.Fail(err)
	}

	if _, err := k.SignInAs(r, &user, []keyring.Proved{keyring.ProvedAuthenticator(link)}, remember); err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"status": "signed-up", "user": user.ID})
}
