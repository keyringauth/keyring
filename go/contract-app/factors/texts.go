// Package factors holds the contract app's own factors.
package factors

import (
	"context"

	"go.laravel.com/mail"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"

	"app/models"
)

// Texts sends the codes of the contract app's own code factor, text, as
// the PHP app's Workbench\App\Factors\TextMessage: a step at sign in sent
// to an address of its own, as a text message to a number given when it's
// added would be. Its "number" is an email address, and a code goes out as
// the verification code email to it, so the suite reads it with the mail
// hook. Only a user who adds one ever sees it.
type Texts struct{}

// Text is the factor, as Keyring is given it.
func Text() keyring.CodeFactor[models.User] {
	return keyring.CodeFactor[models.User]{Key: "text", DefaultName: "Text message", Sender: Texts{}, SentToAnAddress: true}
}

// Deliver mails the code to the number the sign-in method keeps.
func (Texts) Deliver(ctx context.Context, _ *models.User, to keyring.CodeRecipient, code string) error {
	if to.Secret == nil {
		return nil
	}

	message := keyring.VerificationCode{Code: code, Minutes: int(to.ExpiresIn.Minutes()), Enrolling: to.Enrolling}

	return mail.To(mail.Address{Email: *to.Secret}).Send(ctx, message)
}

// NewAuthenticator keeps the number given as phone, required and at most
// 255 characters, in the new sign-in method's secret.
func (Texts) NewAuthenticator(_ context.Context, _ *models.User, input map[string]any) (keyring.NewCodeAuthenticator, error) {
	refuse := func(message string) (keyring.NewCodeAuthenticator, error) {
		return keyring.NewCodeAuthenticator{}, &web.InputError{Fields: validation.Errors{{Field: "phone", Messages: []string{message}}}}
	}

	switch number := input["phone"].(type) {
	case nil:
		return refuse("The phone field is required.")
	case string:
		if number == "" {
			return refuse("The phone field is required.")
		}
		if len([]rune(number)) > 255 {
			return refuse("The phone field must not be greater than 255 characters.")
		}

		return keyring.NewCodeAuthenticator{Secret: &number}, nil
	}

	return refuse("The phone field must be a string.")
}
