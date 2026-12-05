package keyring

import (
	"context"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/queue"
)

// Revoking a provider's refresh token when its link goes, as the PHP
// package's TokenRevocations: a provider that revokes ([TokenRevoker])
// has the refresh token it gave at a sign in kept on the link, as its
// secret, encrypted with the application's key as the PHP package's
// encrypted cast keeps it, and never shown. Whenever the link goes
// (unlinked, removed, or taken with the account, a password reset or an
// undone email change), the token is revoked from the queue
// (revokeProviderToken), still encrypted, so removing a link never waits
// on, or fails with, the provider. A link a provider's own notification
// removes isn't revoked: the provider has already let go.

// ssoSettings is the single sign-on settings of the application's
// Keyring, for what has no user type to find it by, such as a queued job.
type ssoSettings interface {
	ssoConfig() SSO
}

func (k *Keyring[U]) ssoConfig() SSO {
	return k.config.SSO
}

// revokeProviderToken revokes a refresh token at the provider that gave
// it, for a link that's gone, as the PHP package's RevokeProviderToken.
// Its token is as the link kept it, encrypted, so it's never on the queue
// in the clear. It's tried five times, further apart each time, while the
// provider can't be reached or refuses; a provider no longer configured,
// or that no longer revokes, or a token that can't be read any more, has
// nothing to retry.
type revokeProviderToken struct {
	Provider string
	// Token is the refresh token, encrypted with the application's key.
	Token string
}

// JobName keeps the job's name the same wherever the type moves.
func (revokeProviderToken) JobName() string {
	return "keyring.revoke_provider_token"
}

// JobOptions are its tries and how long it waits before each retry.
func (revokeProviderToken) JobOptions() queue.Options {
	return queue.Options{
		Tries:   5,
		Backoff: []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour},
	}
}

// Handle revokes the token.
func (j revokeProviderToken) Handle(ctx context.Context) error {
	built, err := laravel.ServicesOf[ssoSettings](ctx).ssoConfig().provider(j.Provider)
	if err != nil {
		return nil
	}
	revoker, ok := built.IdentityProvider.(TokenRevoker)
	if !ok {
		return nil
	}
	token, err := crypt.DecryptString(ctx, j.Token)
	if err != nil {
		laravel.Report(ctx, err)

		return nil
	}

	return revoker.RevokeToken(ctx, token)
}

// revokes reports whether the provider configured under the name revokes
// refresh tokens.
func (s SSO) revokes(name string) bool {
	built, err := s.provider(name)
	if err != nil {
		return false
	}
	_, ok := built.IdentityProvider.(TokenRevoker)

	return ok
}

// keepRefreshToken keeps the identity's refresh token on the link,
// encrypted, unless its provider can't revoke one. A sign in without one
// keeps the one the link has.
func (k *Keyring[U]) keepRefreshToken(ctx context.Context, linkID string, identity *Identity) error {
	if identity.RefreshToken == "" || !k.config.SSO.revokes(identity.Provider) {
		return nil
	}
	encrypted, err := crypt.EncryptString(ctx, identity.RefreshToken)
	if err != nil {
		return err
	}
	_, err = db.Table("keyring_authenticators").Where("id", "=", linkID).Update(ctx, db.Values{"secret": encrypted})

	return err
}

// refreshTokenFor is what a new link keeps as its secret: the identity's
// refresh token, for a provider that revokes, else nothing.
func (k *Keyring[U]) refreshTokenFor(identity *Identity) *string {
	if identity.RefreshToken == "" || !k.config.SSO.revokes(identity.Provider) {
		return nil
	}
	token := identity.RefreshToken

	return &token
}

// revokeLinkTokens queues the revocation of the refresh tokens the links
// among ids kept, before they're deleted. Inside a transaction, the jobs
// are only queued once it commits. Nothing here stops the deletion: a
// failure is reported.
func revokeLinkTokens(ctx context.Context, ids []string) {
	if len(ids) == 0 {
		return
	}

	type link struct {
		ID     string  `db:"id"`
		Meta   *string `db:"meta"`
		Secret *string `db:"secret"`
	}
	links, err := db.Table("keyring_authenticators").
		Select("id", "meta", "secret").
		Where("factor", "=", "sso").
		WhereNotNull("secret").
		WhereIn("id", ids).
		Get[link](ctx)
	if err != nil {
		laravel.Report(ctx, err)

		return
	}

	for _, found := range links {
		provider, _ := metaValue(found.Meta, "provider").(string)
		if provider == "" || found.Secret == nil || *found.Secret == "" {
			continue
		}
		if _, err := queue.Dispatch(ctx, revokeProviderToken{Provider: provider, Token: *found.Secret}); err != nil {
			laravel.Report(ctx, err)
		}
	}
}

// RevokeLinks revokes, from the queue, the refresh tokens the user's links
// at providers that revoke kept, and deletes those links: what the PHP
// package does as a user is deleted for good. Call it from the code that
// deletes an account, as Keyring for Go doesn't tidy up after a deleted
// user itself.
func (k *Keyring[U]) RevokeLinks(ctx context.Context, user *U) error {
	owner := accountOf(k.config, user)
	ids, err := db.Table("keyring_authenticators").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		Where("factor", "=", "sso").
		Pluck[string](ctx, "id")
	if err != nil {
		return err
	}
	links := make([]authenticator, 0, len(ids))
	for _, id := range ids {
		links = append(links, authenticator{ID: id})
	}

	return deleteAuthenticators(ctx, owner, links)
}
