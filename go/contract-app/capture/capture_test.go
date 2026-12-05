package capture_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"go.laravel.com/mail"

	"app/capture"
)

func TestTheMailerKeepsEachEmailForItsRecipients(t *testing.T) {
	for _, path := range []string{"", filepath.Join(t.TempDir(), "contract.sqlite.mail")} {
		mailer := &capture.Mailer{Path: path}
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				if err := mailer.Send(context.Background(), &mail.Email{To: []mail.Address{{Email: "Taylor@Example.test"}}, Subject: "Hello", Text: "Hi"}); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if err := mailer.Send(context.Background(), &mail.Email{To: []mail.Address{{Email: "other@example.test"}}, Subject: "Other", HTML: "<p>Hi</p>"}); err != nil {
			t.Fatal(err)
		}

		kept, err := mailer.To("taylor@example.TEST")
		if err != nil {
			t.Fatal(err)
		}
		if len(kept) != 20 || kept[0].Subject != "Hello" || *kept[0].Text != "Hi" || kept[0].HTML != nil {
			t.Errorf("with the path %q, the mailer kept %+v", path, kept)
		}
		other, err := mailer.To("other@example.test")
		if err != nil || len(other) != 1 || other[0].Text != nil || *other[0].HTML != "<p>Hi</p>" {
			t.Errorf("with the path %q, the other address has %+v (%v)", path, other, err)
		}
	}
}
