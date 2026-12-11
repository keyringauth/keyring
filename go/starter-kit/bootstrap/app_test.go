package bootstrap

import (
	"testing"

	keyring "keyringauth.com/go"
)

func TestEmailSignInKeepsTheEmailedCodesOwnSettings(t *testing.T) {
	cfg := keyring.Config{}
	cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep().WithLink()

	settings := DefaultSettings()
	settings.EmailSignIn = true
	settings.configureKeyring(&cfg)

	if codes := cfg.Factors.EmailCodes; codes == nil || !codes.SignIn || !codes.Link || codes.Length != 8 {
		t.Fatalf("EMAIL_SIGN_IN replaced the emailed codes' settings: %+v", codes)
	}
}

func TestTheDefaultsLeaveKeyringsSettingsAlone(t *testing.T) {
	cfg := keyring.Config{}
	cfg.Factors.Password = true
	Keyring(&cfg)

	DefaultSettings().configureKeyring(&cfg)

	if !cfg.Factors.Password || cfg.Factors.EmailCodes == nil || cfg.Factors.EmailCodes.SignIn || cfg.Features.LastLoginMethod {
		t.Fatalf("the default settings changed Keyring's: %+v", cfg.Factors)
	}
	if err := DefaultSettings().Validate(); err != nil {
		t.Fatal(err)
	}
}
