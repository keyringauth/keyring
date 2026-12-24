package feature_test

import (
	"testing"

	keyring "keyringauth.com/go"

	"app/tests"
)

func TestTheSignInLinkPageIsThereOnceEmailedCodesSendALink(t *testing.T) {
	// The kit leaves the link off, so its page is only routed once it's on.
	tests.New(t).Get("/login/challenge/email-code/link?token=unknown").AssertNotFound()

	client := tests.New(t, tests.WithKeyring(func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes = cfg.Factors.EmailCodes.WithLink()
	}))

	// A link Keyring didn't make has ended. AssertInertia also checks the
	// kit has resources/js/pages/auth/sign-in-link.tsx.
	client.Get("/login/challenge/email-code/link?token=unknown").
		AssertOK().
		AssertInertia("auth/sign-in-link").
		AssertProp("code", nil).
		AssertProp("sameBrowser", false).
		AssertProp("url", nil).
		AssertProp("expiresAt", nil)
}
