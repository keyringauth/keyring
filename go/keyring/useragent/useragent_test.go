package useragent_test

import (
	"testing"

	"github.com/keyringphp/keyring/go/keyring/useragent"
)

func TestDescribeNamesTheBrowserAndPlatform(t *testing.T) {
	for agent, want := range map[string]string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0":                                                       "Firefox on Windows",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15":                     "Safari on macOS",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0":          "Edge on Windows",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/126.0 Mobile/15E148 Safari/604.1": "Chrome on iPhone",
		"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36":                         "Chrome on ChromeOS",
		"Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0 Mobile Safari/537.36": "Samsung Internet on Android",
		"Opera/9.80 (X11; Linux x86_64) Presto/2.12.388 Version/12.16":                                                                           "Opera on Linux",
		"Mozilla/5.0 (X11; Linux x86_64)": "Linux",
		"curl/8.5.0":                      "",
		"KeyringContract/1.0 (Browser 7)": "",
		"":                                "",
	} {
		if got := useragent.Describe(agent); got != want {
			t.Errorf("Describe(%q) = %q, want %q", agent, got, want)
		}
	}
}
