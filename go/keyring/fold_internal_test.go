package keyring

import (
	"testing"
	"time"
)

func TestAddressesFoldAsThePHPPackageFoldsThem(t *testing.T) {
	t.Parallel()

	// Each made by the PHP package's PendingChange::fold(), as the Rust
	// crate checks them.
	for address, folded := range map[string]string{
		"Taylor@Example.com":                "taylor@example.com",
		"tàylor@example.com":                "taylor@example.com",
		"TÀYLOR@EXAMPLE.COM":                "taylor@example.com",
		"klauß@example.com":                 "klaus@example.com",
		"klauss@example.com":                "klaus@example.com",
		"jürgen@ｅｘａｍｐｌｅ.com":                "jurgen@example.com",
		"zero​width@example.com":            "zerowidth@example.com",
		"Ξενία@example.gr":                  "xenia@example.gr",
		"Øyvind.Ærø@example.no":             "oyvind.aero@example.no",
		"ﬁona@example.com":                  "fiona@example.com",
		"łukasz@example.pl":                 "lukasz@example.pl",
		"Борис@example.ru":                  "boris@example.ru",
		"Ɓob@example.com":                   "bob@example.com",
		"Ələ@example.az":                    "@l@@example.az",
		"Ɛric@example.com":                  "eric@example.com",
		"Ⱥnna@example.com":                  "anna@example.com",
		" spaced @example.com ":             "spaced@example.com",
		"privateuse\U000e0041@example.com": "privateuse@example.com",
	} {
		if got := foldedAddress(address); got != folded {
			t.Errorf("%q folds to %q, want %q", address, got, folded)
		}
	}
}

func TestTheLookupHashIsThePHPPackages(t *testing.T) {
	t.Parallel()

	// hash_hmac('sha256', 'taylor@example.com', hash_hkdf('sha256', $key,
	// 32, 'keyring:reserved-addresses')), by PHP.
	hashed, err := keyedHash([]byte("0123456789abcdef0123456789abcdef"), reservedPurpose, foldedAddress("Tàylor@Example.com "))
	if err != nil {
		t.Fatal(err)
	}
	if hashed != "e2b6850998d26eb4537448ff9478b83bbc962a03ae07c3fd5320257e9fa6e4d4" {
		t.Errorf("the lookup hash is %s", hashed)
	}
}

func TestTheFoldTableIsSortedAndItsRangesApart(t *testing.T) {
	t.Parallel()

	for i, r := range foldTable {
		if r.first > r.last || i > 0 && foldTable[i-1].last >= r.first {
			t.Fatalf("range %d (%#x-%#x) is out of order", i, r.first, r.last)
		}
	}
}

func TestTokensAreKeptAsTheirSHA256(t *testing.T) {
	t.Parallel()

	// hash('sha256', 'confirm'), as the PHP package's hashToken().
	if hashChangeToken("confirm") != "3f267c2ab422e502bad8e60ff9e55666ec59b725e561bf1629c48a1578a08c79" {
		t.Errorf("the token's hash is %s", hashChangeToken("confirm"))
	}

	current := hashChangeToken("current")
	change := pendingChange{ConfirmToken: hashChangeToken("confirm"), CurrentToken: &current, RevertToken: hashChangeToken("revert")}
	if !change.matches(confirmToken, "confirm") || change.matches(confirmToken, "current") || !change.matches(currentToken, "current") || change.matches(revertToken, "") {
		t.Error("the tokens matched the wrong links")
	}
	change.CurrentToken = nil
	if change.matches(currentToken, "current") {
		t.Error("a change that needn't be confirmed from the current address took its token")
	}
}

func TestLinksSayWhenTheyRunOutAsCarbonDoes(t *testing.T) {
	t.Parallel()

	for left, said := range map[int64]string{
		0: "1 second from now", 1: "1 second from now", 59: "59 seconds from now", 60: "1 minute from now",
		24*60*60 - 1: "23 hours from now", 24 * 60 * 60: "1 day from now", 8 * 24 * 60 * 60: "1 week from now",
	} {
		if got := fromNow(secondsOf(left)); got != said {
			t.Errorf("%d seconds is %q, want %q", left, got, said)
		}
	}
}

func secondsOf(seconds int64) time.Duration {
	return time.Duration(seconds) * time.Second
}
