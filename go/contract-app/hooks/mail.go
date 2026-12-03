package hooks

import (
	"go.laravel.com/web"

	"app/services"
)

// Mail answers POST /_keyring-test/mail: the email sent to an address,
// oldest first, as the contract app's mailer kept it. The address needn't
// have an account. A read, so a 200.
func Mail(r *web.Request) *web.Response {
	input, err := r.Validate[Named]()
	if err != nil {
		return web.Fail(err)
	}

	kept, err := services.From(r).Mail.To(*input.Email)
	if err != nil {
		return web.Fail(err)
	}

	// Each without its recipients, as contract/src/hooks.ts reads it.
	type sent struct {
		Subject string  `json:"subject"`
		Text    *string `json:"text"`
		HTML    *string `json:"html"`
	}
	mail := make([]sent, 0, len(kept))
	for _, email := range kept {
		mail = append(mail, sent{email.Subject, email.Text, email.HTML})
	}

	return web.JSON(struct {
		Mail []sent `json:"mail"`
	}{mail})
}
