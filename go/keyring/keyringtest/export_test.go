package keyringtest

import "testing"

// NewFakeForTest is a fake that isn't installed, for a test to install by
// hand.
func NewFakeForTest(t testing.TB) *Fake {
	return &Fake{t: t, decisions: map[string]bool{}}
}
