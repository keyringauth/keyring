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
//
// Revoking a refresh token ends everything the user authorized the
// application to have (Apple's revocation does), so a token whose account
// the user has linked again since isn't revoked: that would end the new
// link's grant too, and a retry can come hours after the link went.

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
	// CredentialID is the credential ID of the link it came from, which
	// names the account at the provider, or "" when it isn't known.
	CredentialID string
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

// Handle revokes the token, unless the account it was for is linked
// again: the link it came from is gone, so any link to it is newer.
func (j revokeProviderToken) Handle(ctx context.Context) error {
	if j.CredentialID != "" {
		linked, err := db.Table("keyring_authenticators").
			Where("factor", "=", "sso").
			Where("credential_id", "=", j.CredentialID).
			Exists(db.Writer(ctx))
		if err != nil {
			return err
		}
		if linked {
			return nil
		}
	}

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

// deleteAuthenticatorRows queues revocations only for links removed by
// this deletion. The query builder clones its filters for the earlier read.
func deleteAuthenticatorRows(ctx context.Context, rows *db.Query) (int64, error) {
	jobs := linkRevocations(ctx, rows)
	removed, err := rows.Delete(ctx)
	if err == nil && removed > 0 {
		revokeLinkTokens(ctx, jobs)
	}

	return removed, err
}

// linkRevocations reads the encrypted tokens while the links still exist.
// A failure is reported but does not block removing a sign-in method.
func linkRevocations(ctx context.Context, rows *db.Query) []revokeProviderToken {
	type link struct {
		Meta         *string `db:"meta"`
		Secret       *string `db:"secret"`
		CredentialID *string `db:"credential_id"`
	}
	links, err := rows.Select("meta", "secret", "credential_id").
		Where("factor", "=", "sso").
		WhereNotNull("secret").
		Get[link](db.Writer(ctx))
	if err != nil {
		laravel.Report(ctx, err)

		return nil
	}

	var jobs []revokeProviderToken
	for _, found := range links {
		provider, _ := metaValue(found.Meta, "provider").(string)
		if provider == "" || found.Secret == nil || *found.Secret == "" {
			continue
		}
		job := revokeProviderToken{Provider: provider, Token: *found.Secret}
		if found.CredentialID != nil {
			job.CredentialID = *found.CredentialID
		}
		jobs = append(jobs, job)
	}

	return jobs
}

// revokeLinkTokens queues the revocations linkRevocations read, once the
// links are deleted. queue.Dispatch waits for the outermost transaction to
// commit and drops the job if it rolls back, so a link whose deletion
// rolls back keeps working. A failure to queue is reported.
func revokeLinkTokens(ctx context.Context, jobs []revokeProviderToken) {
	for _, job := range jobs {
		if _, err := queue.Dispatch(ctx, job); err != nil {
			laravel.Report(ctx, err)
		}
	}
}

// RevokeLinks removes the user's provider links and queues revocation of
// their refresh tokens. [Keyring.UserDeleted] already does this when an
// account is permanently deleted.
func (k *Keyring[U]) RevokeLinks(ctx context.Context, user *U) error {
	if user == nil {
		return errNoUser
	}
	owner := accountOf(k.config, user)
	ids, err := db.Table("keyring_authenticators").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		Where("factor", "=", "sso").
		Pluck[string](db.Writer(ctx), "id")
	if err != nil {
		return err
	}
	links := make([]authenticator, 0, len(ids))
	for _, id := range ids {
		links = append(links, authenticator{ID: id})
	}

	return deleteAuthenticators(ctx, owner, links)
}
