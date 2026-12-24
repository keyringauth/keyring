package keyring

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestEveryPageKeyringRendersIsOneItKnows reads the package's source for
// every page render is given, so a new page can't be left out of
// pageNames, which Config.check takes names from: a name given as a
// literal, or the page variable challenge.go picks challenge or confirm
// with.
func TestEveryPageKeyringRendersIsOneItKnows(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	renders := regexp.MustCompile(`k\.render\(r, ([^,]+),`)
	picks := regexp.MustCompile(`\bpage :?= ("[^"]*")`)
	found := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range renders.FindAllStringSubmatch(string(source), -1) {
			switch argument := match[1]; {
			case strings.HasPrefix(argument, `"`):
				name, _ := strconv.Unquote(argument)
				found[name] = true
			case argument == "page":
				for _, pick := range picks.FindAllStringSubmatch(string(source), -1) {
					name, _ := strconv.Unquote(pick[1])
					found[name] = true
				}
			default:
				t.Errorf("%s renders the page %s, which this test can't read: give the name as a literal, or teach the test", file, argument)
			}
		}
	}

	if len(found) == 0 {
		t.Fatal("found no pages rendered, so the test reads the source wrong")
	}
	for name := range found {
		if !slices.Contains(pageNames, name) {
			t.Errorf("Keyring renders the page %q, which pageNames leaves out, so Config.Page would refuse it", name)
		}
	}
	for _, name := range pageNames {
		if !found[name] {
			t.Errorf("pageNames has %q, which Keyring never renders", name)
		}
	}
}

func TestACopyOfTheSettingsKeepsItsOwnPages(t *testing.T) {
	t.Parallel()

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
