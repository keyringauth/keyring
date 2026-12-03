package factors_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.laravel.com/web"

	"app/factors"
)

func TestATextIsAddedWithTheNumberGivenAsPhone(t *testing.T) {
	made, err := factors.Texts{}.NewAuthenticator(context.Background(), nil, map[string]any{"phone": "text@texts.test"})
	if err != nil || made.Secret == nil || *made.Secret != "text@texts.test" {
		t.Errorf("made %v, %v", made, err)
	}

	for phone, message := range map[any]string{
		nil:                      "The phone field is required.",
		"":                       "The phone field is required.",
		7:                        "The phone field must be a string.",
		strings.Repeat("x", 256): "The phone field must not be greater than 255 characters.",
	} {
		_, err := factors.Texts{}.NewAuthenticator(context.Background(), nil, map[string]any{"phone": phone})
		invalid, ok := errors.AsType[*web.InputError](err)
		if !ok || invalid.Fields[0].Field != "phone" || invalid.Fields[0].Messages[0] != message {
			t.Errorf("%v: %v", phone, err)
		}
	}
}

func TestTheTextFactorIsAStepToAnAddressOfItsOwn(t *testing.T) {
	text := factors.Text()
	if text.Key != "text" || text.DefaultName != "Text message" || !text.SentToAnAddress || text.OnePerUser {
		t.Errorf("%+v", text)
	}
}
