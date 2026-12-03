package factors_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"

	"app/factors"
)

func TestAPartnersTokenIsCheckedAsThePHPAppsRulesCheckIt(t *testing.T) {
	if err := (factors.Partners{}).Validate(nil, map[string]any{"token": "abc"}); err != nil {
		t.Errorf("a token was refused: %v", err)
	}

	for token, message := range map[any]string{
		nil:                      "The token field is required.",
		"":                       "The token field is required.",
		7:                        "The token field must be a string.",
		strings.Repeat("x", 256): "The token field must not be greater than 255 characters.",
	} {
		err := factors.Partners{}.Validate(nil, map[string]any{"token": token})
		invalid, ok := errors.AsType[*web.InputError](err)
		if !ok || invalid.Fields[0].Field != "token" || invalid.Fields[0].Messages[0] != message {
			t.Errorf("%v: %v", token, err)
		}
	}
}

func TestThePartnerFactorIsKnowledgeNamedByItsToken(t *testing.T) {
	partner := factors.Partner()
	if partner.Key != "partner" || partner.DefaultName != "Partner" || !slices.Equal(partner.Categories, []string{keyring.Knowledge}) ||
		!slices.Equal(partner.IdentifiedBy, []string{"token"}) || partner.PhishingResistant || partner.DeviceBound {
		t.Errorf("%+v", partner)
	}
}
