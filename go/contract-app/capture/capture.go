// Package capture is the contract app's mailer, which keeps every email
// it's given rather than sending it, for the mail hook to read back, as
// the PHP contract app's listener on MessageSent and the Rust app's
// capture mailer do. Nothing leaves the app.
package capture

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"

	"go.laravel.com/mail"
)

// Mail is one email, as the mail hook answers it, in the PHP app's order.
// A body the email has none of is null.
type Mail struct {
	To      []string `json:"to"`
	Subject string   `json:"subject"`
	Text    *string  `json:"text"`
	HTML    *string  `json:"html"`
}

// Mailer keeps every email in Path, one JSON object a line, as
// contract/README.md says (next to the database, as
// $KEYRING_CONTRACT_DATABASE.mail), or in memory when Path is empty, as a
// test's app has no database file.
type Mailer struct {
	Path string

	mu   sync.Mutex
	kept []Mail
}

// Send keeps the email, with its recipients' addresses lowercased.
func (m *Mailer) Send(_ context.Context, email *mail.Email) error {
	kept := Mail{To: []string{}, Subject: email.Subject}
	for _, to := range email.To {
		kept.To = append(kept.To, strings.ToLower(to.Email))
	}
	if email.Text != "" {
		kept.Text = &email.Text
	}
	if email.HTML != "" {
		kept.HTML = &email.HTML
	}

	// One email at a time, and one write of the whole line, so two sent at
	// once never interleave.
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.Path == "" {
		m.kept = append(m.kept, kept)

		return nil
	}

	line, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(m.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(append(line, '\n'))

	return errors.Join(err, file.Close())
}

// To returns the email kept for an address, oldest first.
func (m *Mailer) To(address string) ([]Mail, error) {
	address = strings.ToLower(address)

	m.mu.Lock()
	all := m.kept
	var raw []byte
	var err error
	if m.Path != "" {
		raw, err = os.ReadFile(m.Path)
	}
	m.mu.Unlock()

	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	if m.Path != "" {
		all = nil
		for line := range strings.SplitSeq(string(raw), "\n") {
			if line == "" {
				continue
			}
			var kept Mail
			if err := json.Unmarshal([]byte(line), &kept); err != nil {
				return nil, err
			}
			all = append(all, kept)
		}
	}

	found := []Mail{}
	for _, kept := range all {
		for _, to := range kept.To {
			if to == address {
				found = append(found, kept)

				break
			}
		}
	}

	return found, nil
}
