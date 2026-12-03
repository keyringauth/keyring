// Package useragent names a browser for people, as Keyring's PHP package's
// UserAgent does: just enough of the user agent to say "Firefox on
// Windows". It's a name to recognise a session or device by, never
// anything to trust: the browser says what it likes.
package useragent

import "strings"

// browsers are the browsers Describe names, in the order it looks for
// them: the first one found names it, as Edge's user agent says Chrome and
// Safari too.
var browsers = []struct {
	name  string
	signs []string
}{
	{"Edge", []string{"Edg/", "Edge/", "EdgA/", "EdgiOS/"}},
	{"Opera", []string{"OPR/", "Opera"}},
	{"Samsung Internet", []string{"SamsungBrowser"}},
	{"Firefox", []string{"Firefox/", "FxiOS"}},
	{"Chrome", []string{"Chrome/", "CriOS"}},
	{"Safari", []string{"Safari/"}},
}

// platforms are the platforms Describe names, in the order it looks for
// them, as an iPhone's user agent says Mac OS X too.
var platforms = []struct {
	name  string
	signs []string
}{
	{"iPhone", []string{"iPhone"}},
	{"iPad", []string{"iPad"}},
	{"Android", []string{"Android"}},
	{"ChromeOS", []string{"CrOS"}},
	{"Windows", []string{"Windows"}},
	{"macOS", []string{"Macintosh", "Mac OS X"}},
	{"Linux", []string{"Linux"}},
}

// Describe names the browser and platform userAgent names, such as
// "Firefox on Windows", or whichever of the two it names alone. It returns
// "" for a user agent that names neither.
func Describe(userAgent string) string {
	browser := find(browsers, userAgent)
	platform := find(platforms, userAgent)

	if browser == "" || platform == "" {
		return browser + platform
	}

	return browser + " on " + platform
}

func find(names []struct {
	name  string
	signs []string
}, userAgent string) string {
	for _, candidate := range names {
		for _, sign := range candidate.signs {
			if strings.Contains(userAgent, sign) {
				return candidate.name
			}
		}
	}

	return ""
}
