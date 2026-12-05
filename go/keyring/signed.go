package keyring

import (
	"context"
	"errors"
	"net/url"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/urls"
)

// Signed links as the PHP package signs them, relative to the site
// (Url::signed(), Laravel's temporarySignedRoute(..., absolute: false)), and
// checks them ("keyring.signed:relative" and ValidatePostedSignature), so a
// link either side emails opens on the other.
//
// Laravel for Go's signature is Laravel's: HMAC-SHA256, in hex, keyed with
// APP_KEY as the text it is (base64: and all) or one of APP_PREVIOUS_KEYS,
// compared in constant time. Its own signed URLs sign the whole URL, origin
// included, so Keyring signs with a generator of its own that has no root:
// the path and query alone, such as /devices/01j…/report?expires=1767225600.
// expires is in seconds since the epoch, and a link is good up to that
// second.

// relativeLinks is a generator that signs and checks links relative to the
// site, with the application's keys and clock.
func relativeLinks(ctx context.Context) *urls.Generator {
	cfg := config.From(ctx)

	return &urls.Generator{
		Key:          cfg.App.Key,
		PreviousKeys: cfg.App.PreviousKeys,
		Now:          func() time.Time { return date.Now(ctx) },
	}
}

// signLink signs path, which is already escaped, to work until expires, and
// returns it with expires and signature in its query, relative to the site.
func signLink(ctx context.Context, path string, expires time.Time) (string, error) {
	return relativeLinks(ctx).TemporarySignedURLUntil(path, expires, nil)
}

// linkRefusal is why a link was turned away, as the PHP package's
// LinkRefused says it: "signature" when the signature isn't one of the
// keys' for what the link holds, "expired" when it is and the link has run
// out. It's "" for a link that's good, and err is anything else that went
// wrong, such as there being no APP_KEY.
func linkRefusal(ctx context.Context, link *url.URL) (reason string, err error) {
	switch err := relativeLinks(ctx).Verify(link); {
	case err == nil:
		return "", nil
	case errors.Is(err, urls.ErrExpired):
		return "expired", nil
	case errors.Is(err, urls.ErrInvalidSignature):
		return "signature", nil
	default:
		return "", err
	}
}

// postedLinkRefusal checks a link whose page posted its expires and
// signature back in the body, to the same path without them, as the PHP
// package's ValidatePostedSignature: as if they'd come in the path's
// query, in that order, as http_build_query() writes them.
func postedLinkRefusal(ctx context.Context, path *url.URL, expires, signature string) (string, error) {
	link := &url.URL{
		Path:     path.Path,
		RawPath:  path.RawPath,
		RawQuery: "expires=" + url.QueryEscape(expires) + "&signature=" + url.QueryEscape(signature),
	}

	return linkRefusal(ctx, link)
}
