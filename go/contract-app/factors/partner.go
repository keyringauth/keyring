package factors

import (
	"context"
	"errors"
	"time"
	"unicode/utf8"

	"go.laravel.com/cache"
	"go.laravel.com/db"
	"go.laravel.com/str"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"

	"app/models"
)

// PartnerKey is the key of the contract app's own primary factor, as the
// routes name it.
const PartnerKey = "partner"

// partnerTokensLast is how long a partner's token is good for.
const partnerTokensLast = 10 * time.Minute

// Partners checks the contract app's own primary factor, partner, as the
// PHP app's Workbench\App\Factors\Partner: it signs in whoever a partner's
// one-time token names, as a partner service's callback would. The
// partner-token test hook issues the tokens. Its proof is who it found, so
// it only ever starts a sign in.
type Partners struct{}

// Partner is the factor, as Keyring is given it: something the user knows,
// named by the token.
func Partner() keyring.PrimaryFactor[models.User] {
	return keyring.PrimaryFactor[models.User]{
		Key: PartnerKey, DefaultName: "Partner", Identifies: Partners{},
		Categories: []string{keyring.Knowledge}, IdentifiedBy: []string{"token"},
	}
}

// Validate checks the token as the PHP app's identificationRules() do:
// required, a string, and at most 255 characters.
func (Partners) Validate(_ *web.Request, input map[string]any) error {
	refuse := func(message string) error {
		return &web.InputError{Fields: validation.Errors{{Field: "token", Messages: []string{message}}}}
	}

	switch token := input["token"].(type) {
	case nil:
		return refuse("The token field is required.")
	case string:
		switch {
		case token == "":
			return refuse("The token field is required.")
		case utf8.RuneCountInString(token) > 255:
			return refuse("The token field must not be greater than 255 characters.")
		}

		return nil
	}

	return refuse("The token field must be a string.")
}

// Identify is whoever the token names, once: it's spent as it's read.
func (Partners) Identify(r *web.Request, input map[string]any) (*keyring.Identified[models.User], error) {
	token, _ := input["token"].(string)
	id, ok, err := cache.Pull[int64](r, partnerCacheKey(token))
	if err != nil || !ok {
		return nil, err
	}

	user, err := db.Table("users").Where("id", "=", id).First[models.User](r)
	if _, missing := errors.AsType[*db.NotFoundError](err); missing {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &keyring.Identified[models.User]{User: &user}, nil
}

// Verify passes: the proof is who Identify found.
func (Partners) Verify(*web.Request, *models.User, keyring.PrimaryAuthenticator, map[string]any) (bool, error) {
	return true, nil
}

// IssuePartnerToken is a token naming the user, good for ten minutes and
// one sign in.
func IssuePartnerToken(ctx context.Context, user *models.User) (string, error) {
	token := str.Random(40)

	return token, cache.Put(ctx, partnerCacheKey(token), user.ID, partnerTokensLast)
}

// partnerCacheKey is where a token is kept, in the cache.
func partnerCacheKey(token string) string {
	return "contract:partner:" + token
}
