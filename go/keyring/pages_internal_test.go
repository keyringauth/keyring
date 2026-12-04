package keyring

import "testing"

func TestACopyOfTheSettingsKeepsItsOwnPages(t *testing.T) {
	var original Config
	original.Page("login", "Auth/Login")
	copied := original
	copied.Page("login", "Auth/SignIn")
	copied.Page("register", "Auth/Register")

	if original.pages["login"].component != "Auth/Login" || len(original.pages) != 1 {
		t.Errorf("the original's pages are %v, want only login as Auth/Login", original.pages)
	}
	if copied.pages["login"].component != "Auth/SignIn" || len(copied.pages) != 2 {
		t.Errorf("the copy's pages are %v, want login as Auth/SignIn and register", copied.pages)
	}
}
