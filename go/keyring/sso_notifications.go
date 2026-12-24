package keyring

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	laravel "go.laravel.com"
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

// providerNotificationWorkingFor is how long a notification being acted on
// holds its ID, the PHP package's ProviderNotifications::WORKING_FOR, so a
// copy that comes meanwhile is answered 503 and sent again, rather than
// taken for done when the work may still fail. Longer than the work takes,
// and short enough that one whose process died partway is acted on when
// the provider next sends it.
const providerNotificationWorkingFor = 5 * time.Minute

// errNotificationWorking is handleNotification's error for a copy of a
// notification that's still being acted on.
var errNotificationWorking = errors.New("keyring: the notification is already being acted on")

// ProviderNotification is what a provider told the application about one of
// its users, once it's checked to be the provider's, as the PHP package's
// ProviderNotification. The issuer and subject name the account, as an
// Identity's do. Keyring acts on four types: [NotificationConsentRevoked]
// signs the user out and forgets the link's refresh token,
// [NotificationAccountDeleted] signs them out and unlinks them, and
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
	// Time is when it happened, in seconds since the epoch, or failing
	// that when the provider sent it, or nil when it doesn't say.
	Time *int64
}

// SignsOut reports whether the user is gone from the provider for the
// application: they stopped using it with the application, or deleted
// their account there. Either way Keyring signs them out.
func (n ProviderNotification) SignsOut() bool {
	return n.Type == NotificationConsentRevoked || n.Type == NotificationAccountDeleted
}

// Unlinks reports whether the account at the provider is gone for good,
// and the link with it: they deleted it there.
func (n ProviderNotification) Unlinks() bool {
	return n.Type == NotificationAccountDeleted
}

// HappenedBefore reports whether it happened before the moment given, in
// seconds since the epoch: about a link made since, it's stale. One that
// doesn't say when it happened isn't.
func (n ProviderNotification) HappenedBefore(unix int64) bool {
	return n.Time != nil && *n.Time < unix
}

// ProviderNotified is dispatched when an identity provider told the
// application about a user's link, server to server, and Keyring acted on
// it, as the PHP package's event: for consent-revoked, the user is signed
// out and the link's refresh token forgotten, for account-delete, they're
// signed out and the link is deleted once the event's listeners are done
// (logged as provider_unlinked), and for email-disabled and email-enabled,
// the link's meta says whether the relay address forwards mail
// (email_forwarding). Listen for the email ones to ask the user for an
// address that reaches them.
type ProviderNotified[U any] struct {
	User            *U
	AuthenticatorID string
	Name            string
	Notification    ProviderNotification
}

// ssoNotify answers POST /auth/{provider}/notifications, without the
// session: a notification checked to be the provider's is acted on once,
// and answered 200 with {}, as is a copy or one for an account nobody
// linked, so the provider stops sending it. One that isn't the provider's
// is a 400, and one that can't be checked because the provider's keys
// can't be read, or whose copy is still being acted on, is a 503, so the
// provider sends it again. A provider that sends none is a 404.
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
		if failed.Reason == SSOUnavailable {
			return web.JSON(map[string]any{"message": "The notification could not be checked."}).WithStatus(http.StatusServiceUnavailable)
		}

		return web.JSON(map[string]any{"message": "The notification was refused."}).WithStatus(http.StatusBadRequest)
	}
	if err != nil {
		return web.Fail(err)
	}
	err = k.handleNotification(r, *notification)
	if errors.Is(err, errNotificationWorking) {
		return web.JSON(map[string]any{"message": "The notification is being acted on."}).WithStatus(http.StatusServiceUnavailable)
	}
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{})
}

// handleNotification acts on the notification unless it was acted on
// before, as the PHP package's ProviderNotifications. Its ID is held while
// it's acted on, so a copy that comes meanwhile gets errNotificationWorking,
// and only remembered once that succeeds: one whose work fails is
// forgotten, so the provider's next try acts on it. Both are keys that are
// there or not, whatever their value, as the PHP package keeps them, so the
// packages read each other's in a shared cache.
//
// A user who stopped using the provider with the application is signed
// out everywhere, as the provider asks, and the link's refresh token,
// which no longer works, is forgotten without revoking it; the link stays,
// so they can sign in with the provider again. A user who deleted their
// account there is signed out and unlinked, even when the link was their
// only way in, and logged as provider_unlinked. Neither touches a link
// made, or signed in with, after the event happened: then only the
// sessions that started before the event end. A relay address that
// stopped or started forwarding mail is kept on the link. A notification
// for an account nobody linked does nothing.
func (k *Keyring[U]) handleNotification(ctx context.Context, notification ProviderNotification) error {
	id := sha256Hex(notification.Provider + "\x00" + notification.ID)
	done, working := "keyring:sso:notification:"+id, "keyring:sso:notification-working:"+id
	first, err := cache.Add(ctx, working, true, providerNotificationWorkingFor)
	if err != nil {
		return err
	}
	if !first {
		return errNotificationWorking
	}
	defer func() {
		if err := cache.Forget(ctx, working); err != nil {
			laravel.Report(ctx, err)
		}
	}()

	acted, err := cache.Has(ctx, done)
	if err != nil || acted {
		return err
	}
	if err := k.actOnNotification(ctx, notification); err != nil {
		return err
	}

	return cache.Put(ctx, done, true, providerNotificationsFor)
}

// Lock the link before checking the grant. The no-op write also acquires
// the lock on SQLite, as lockChange does. The caller owns the transaction.
func (k *Keyring[U]) lockNotificationLink(ctx context.Context, notification ProviderNotification) (*linkedRow, error) {
	identity := &Identity{Issuer: notification.Issuer, Subject: notification.Subject}
	if _, err := db.Exec(ctx, "update keyring_authenticators set updated_at = updated_at where factor = 'sso' and credential_id = ?", ssoCredentialID(identity.Issuer, identity.Subject)); err != nil {
		return nil, err
	}

	return k.ssoLinked(db.Writer(ctx), identity)
}

// Keep listeners outside the link transaction. Ordinary listeners run
// after commit in Go and Rust, where their errors would be reported but
// Apple would never retry. Deletion waits for a successful listener.
func (k *Keyring[U]) actOnNotification(ctx context.Context, notification ProviderNotification) error {
	email := notification.Type == NotificationEmailDisabled || notification.Type == NotificationEmailEnabled
	if !notification.SignsOut() && !email {
		return nil
	}

	var link *linkedRow
	var user *U
	var earlier bool
	err := db.Transaction(ctx, func(ctx context.Context) error {
		var err error
		link, err = k.lockNotificationLink(ctx, notification)
		if err != nil || link == nil || link.Type != k.config.AuthenticatableType {
			return err
		}
		user, err = k.users.Find(db.Writer(ctx), strconv.FormatInt(link.AuthenticatableID, 10))
		if err != nil || user == nil {
			return err
		}
		if notification.SignsOut() {
			earlier = predates(notification, link.authenticator)
			if !earlier && !notification.Unlinks() {
				// The provider already let the token go.
				_, err = db.Table("keyring_authenticators").Where("id", "=", link.ID).Update(ctx, db.Values{"secret": nil})
			}

			return err
		}

		meta, err := withMeta(link.Meta, "email_forwarding", notification.Type == NotificationEmailEnabled)
		if err != nil {
			return err
		}

		return saveLink(ctx, link.authenticator, meta, false, nil)
	})
	if err != nil || user == nil {
		return err
	}

	if earlier {
		return k.signOutEarlier(ctx, user, notification)
	}
	if notification.SignsOut() {
		count, err := k.signOutEverywhere(ctx, user, "", reasonProviderSignedOut)
		if err != nil {
			return err
		}
		if err := event.Dispatch(ctx, SessionsRevoked[U]{User: user, Count: count}); err != nil {
			return err
		}
	}

	if err := event.Dispatch(ctx, ProviderNotified[U]{User: user, AuthenticatorID: link.ID, Name: link.Name, Notification: notification}); err != nil {
		return err
	}
	if notification.Unlinks() {
		return k.unlinkNotified(ctx, user, *link, notification)
	}

	return nil
}

// signOutEarlier, for a sign-out older than the link's latest sign in, as
// the PHP package's ProviderNotifications::signOutEarlier(), ends only the
// sessions that started before it happened, give or take ssoLeeway, which
// the provider's sign-out was about. The ones the user has signed in to
// since, the link and its new refresh token stay.
func (k *Keyring[U]) signOutEarlier(ctx context.Context, user *U, notification ProviderNotification) error {
	// predates only matches a known time. No login predates the Unix epoch.
	if *notification.Time <= ssoLeeway {
		return nil
	}
	count, err := revokeStartedBefore(ctx, accountOf(k.config, user), *notification.Time-ssoLeeway, reasonProviderSignedOut, unixNow(ctx))
	if err != nil {
		return err
	}
	if count == 0 {
		return nil
	}

	return event.Dispatch(ctx, SessionsRevoked[U]{User: user, Count: count})
}

// predates reports whether the sign-out happened before the link was last
// made or signed in with, as the PHP package's
// ProviderNotifications::predates(): a late copy of one about an earlier
// grant, which would sign the user out of the new one and forget its
// refresh token. A sign in with the provider stamps last_used_at, so a
// user who stopped using it and then signed in with it again keeps the new
// sign in.
//
// The provider's clock and the application's can disagree, so the event
// has to be more than ssoLeeway seconds older than that to be left alone.
// Erring that way means a copy that's only just late still signs the user
// out, which they undo by signing in again, while one made seconds after a
// sign in, by a clock running behind, is never dropped.
func predates(notification ProviderNotification, link authenticator) bool {
	var latest int64
	for _, at := range []*time.Time{link.CreatedAt, link.LastUsedAt} {
		if at != nil {
			latest = max(latest, at.Unix())
		}
	}

	return latest > 0 && notification.HappenedBefore(latest-ssoLeeway)
}

// unlinkNotified deletes the link without revoking its token, which the
// provider has already let go of, and logs it as provider_unlinked.
func (k *Keyring[U]) unlinkNotified(ctx context.Context, user *U, link linkedRow, notification ProviderNotification) error {
	var removed int64
	err := db.Transaction(ctx, func(ctx context.Context) error {
		// A sign-in or relink may have completed while the listener ran.
		current, err := k.lockNotificationLink(ctx, notification)
		if err != nil || current == nil || current.ID != link.ID || predates(notification, current.authenticator) {
			return err
		}
		removed, err = db.Table("keyring_authenticators").Where("id", "=", link.ID).Delete(ctx)
		if err != nil || removed == 0 {
			return err
		}
		_, err = db.Table("keyring_failure_counts").
			Where("authenticatable_type", "=", link.Type).
			Where("authenticatable_id", "=", link.AuthenticatableID).
			Where("authenticator", "=", link.ID).
			Delete(ctx)

		return err
	})
	if err != nil || removed == 0 {
		return err
	}

	k.Record(ctx, Entry[U]{Type: "provider_unlinked", User: user, Factor: "sso", Meta: Meta{
		{Key: "name", Value: link.Name},
		{Key: "provider", Value: notification.Provider},
		{Key: "reason", Value: notification.Type},
	}})

	return nil
}
