package main

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

// What is in SIGILL_KEY is a system's key or an error: it is never sent as if it were an API key.
func TestSystemKey_IsNeverTakenForAnAPIKey(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 48)))
	for _, c := range []struct{ key, api, account string }{
		{"sgk_" + payload, "old", "system|"}, {payload, "old", ""}, {" ", "old", ""}, {"", "sgk_" + payload, "system|"}, {"", "sgk_" + payload[:20], ""}, {"", "old", "apikey|"},
	} {
		_, account, err := newBackend(context.Background(), config{APIURL: "https://x", SystemKey: c.key, APIKey: c.api, DataDir: t.TempDir()})
		if (err == nil) != (c.account != "") || !strings.HasPrefix(account, c.account) {
			t.Errorf("%q %q: %q %v", c.key, c.api, account, err)
		}
	}
}
