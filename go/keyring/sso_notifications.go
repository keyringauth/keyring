package keyring

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// What an identity provider tells the application about its users, server
// to server, as the PHP package's ProviderNotifications: Apple's when a
// user stops using it with the application, deletes their Apple Account,
// or turns their relay address off or on. Keyring takes them at POST
// /auth/{provider}/notifications, once each.

// The types of notification Keyring acts on, as the PHP package's
// ProviderNotification constants.
const (
	NotificationConsentRevoked = "consent-revoked"
	NotificationAccountDeleted = "account-delete"
	NotificationEmailDisabled  = "email-disabled"
	NotificationEmailEnabled   = "email-enabled"
)

// providerNotificationsFor is how long a notification's ID is remembered:
// longer than providers keep sending one again, and longer than Apple's
// driver takes one for. The PHP package's ProviderNotifications::REMEMBER_FOR.
const providerNotificationsFor = 2 * 24 * time.Hour

// ProviderNotification is what a provider told the application about one of
// its users, once it's checked to be the provider's, as the PHP package's
// ProviderNotification. The issuer and subject name the account, as an
// Identity's do. Keyring acts on four types: [NotificationConsentRevoked]
// and [NotificationAccountDeleted] unlink the user, and
// [NotificationEmailDisabled] and [NotificationEmailEnabled] say whether
// their private relay address forwards mail. Any other is acknowledged and
// left alone.
type ProviderNotification struct {
	Provider string
	Issuer   string
	Subject  string
	Type     string
	// ID is the notification's own, the same each time the provider sends
	// it again.
	ID string
	// Email is the address it names, for the email types.
	Email *string
	// Event is everything the provider said, as it said it.
	Event map[string]any
}

// Unlinks reports whether the user is gone: they stopped using the
// provider with the application, or deleted their account there.
func (n ProviderNotification) Unlinks() bool {
	return n.Type == NotificationConsentRevoked || n.Type == NotificationAccountDeleted
}

// ProviderNotified is dispatched when an identity provider told the
// application about a user's link, server to server, and Keyring acted on
// it, as the PHP package's event: for consent-revoked and account-delete,
// the link is already gone (logged as provider_unlinked), and for
// email-disabled and email-enabled, the link's meta says whether the relay
// address forwards mail (email_forwarding). Listen for the email ones to
// ask the user for an address that reaches them.
type ProviderNotified[U any] struct {
	User            *U
	AuthenticatorID string
	Name            string
	Notification    ProviderNotification
}

// ssoNotify answers POST /auth/{provider}/notifications, without the
// session: a notification checked to be the provider's is acted on once,
// and answered 200, as is a copy or one for an account nobody linked, so
// the provider stops sending it. One that isn't the provider's is a 400.
// A provider that sends none is a 404.
func (k *Keyring[U]) ssoNotify(r *web.Request, provider string) *web.Response {
	built, err := k.config.SSO.provider(provider)
	if err != nil {
		return web.Fail(err)
	}
	receiver, ok := built.IdentityProvider.(NotificationReceiver)
	if !ok {
		return web.Abort(http.StatusNotFound)
	}

	body, err := r.Bind[map[string]any]()
	if err != nil {
		body = map[string]any{}
	}
	notification, err := receiver.Notification(r, body)
	if failed, ok := errors.AsType[*SSOFailed](err); ok {
		reportSSO(r, failed)

		return web.JSON(map[string]any{"message": "The notification was refused."}).WithStatus(http.StatusBadRequest)
	}
	if err != nil {
		return web.Fail(err)
	}
	if err := k.handleNotification(r, *notification); err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{})
}

// handleNotification acts on the notification unless it was acted on
// before: it unlinks a user who's gone, without revoking anything, since
// the provider has already let go, or keeps on the link whether their
// relay address forwards mail. A notification for an account nobody
// linked does nothing.
func (k *Keyring[U]) handleNotification(ctx context.Context, notification ProviderNotification) error {
	first, err := cache.Add(ctx, "keyring:sso:notification:"+sha256Hex(notification.Provider+"\x00"+notification.ID), true, providerNotificationsFor)
	if err != nil || !first {
		return err
	}

	link, err := k.ssoLinked(ctx, &Identity{Issuer: notification.Issuer, Subject: notification.Subject})
	if err != nil || link == nil || link.Type != k.config.AuthenticatableType {
		return err
	}
	user, err := k.users.Find(ctx, strconv.FormatInt(link.AuthenticatableID, 10))
	if err != nil || user == nil {
		return err
	}

	switch {
	case notification.Unlinks():
		if err := k.unlinkNotified(ctx, user, *link, notification); err != nil {
			return err
		}
	case notification.Type == NotificationEmailDisabled || notification.Type == NotificationEmailEnabled:
		meta, err := withMeta(link.Meta, "email_forwarding", notification.Type == NotificationEmailEnabled)
		if err != nil {
			return err
		}
		if err := saveLinkMeta(ctx, link.authenticator, meta, false); err != nil {
			return err
		}
	default:
		return nil
	}

	return event.Dispatch(ctx, ProviderNotified[U]{User: user, AuthenticatorID: link.ID, Name: link.Name, Notification: notification})
}

// unlinkNotified deletes the link without revoking its token, and logs it
// as provider_unlinked.
func (k *Keyring[U]) unlinkNotified(ctx context.Context, user *U, link linkedRow, notification ProviderNotification) error {
	if _, err := db.Table("keyring_authenticators").Where("id", "=", link.ID).Delete(ctx); err != nil {
		return err
	}
	_, err := db.Table("keyring_failure_counts").
		Where("authenticatable_type", "=", link.Type).
		Where("authenticatable_id", "=", link.AuthenticatableID).
		Where("authenticator", "=", link.ID).
		Delete(ctx)
	if err != nil {
		return err
	}

	k.Record(ctx, Entry[U]{Type: "provider_unlinked", User: user, Factor: "sso", Meta: Meta{
		{Key: "name", Value: link.Name},
		{Key: "provider", Value: notification.Provider},
		{Key: "reason", Value: notification.Type},
	}})

	return nil
}
