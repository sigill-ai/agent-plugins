package sigill

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testKey = systemPrefix + base64.RawURLEncoding.EncodeToString(append([]byte("0123456789abcdef"), []byte(strings.Repeat("k", 32))...))

// signIn is Sigill as a system sees it: it checks the signed request, gives access, and seals.
type signIn struct {
	t              *testing.T
	key            *ecdsa.PublicKey
	url            string
	asked, sealed  int
	seen           map[string]bool
	exchange, seal int // answer this instead, when set
	turnDown       string
	leaked         bool
}

func (s *signIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	s.leaked = s.leaked || strings.Contains(fmt.Sprint(r.Header, r.Form), testKey[60:])
	if r.URL.Path == "/oauth/token" {
		s.asked++
		if s.exchange != 0 {
			w.WriteHeader(s.exchange)
			fmt.Fprint(w, `{"error":"invalid_client","error_description":"This system was disconnected in Sigill."}`)
			return
		}
		part := strings.Split(r.Form.Get("client_assertion"), ".")
		sig, _ := base64.RawURLEncoding.DecodeString(part[2])
		sum := sha256.Sum256([]byte(part[0] + "." + part[1]))
		var c struct {
			Iss, Sub, Aud, Jti string
			Exp                int64
		}
		raw, _ := base64.RawURLEncoding.DecodeString(part[1])
		_ = json.Unmarshal(raw, &c)
		if len(sig) != 64 || !ecdsa.Verify(s.key, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			s.t.Error("the signature does not fit the key")
		}
		if c.Iss != "30313233-3435-3637-3839-616263646566" || c.Sub != c.Iss || c.Aud != s.url || c.Jti == "" || s.seen[c.Jti] || time.Until(time.Unix(c.Exp, 0)) > 5*time.Minute {
			s.t.Errorf("signed request: %+v", c)
		}
		s.seen[c.Jti] = true
		fmt.Fprintf(w, `{"access_token":"access-%d","expires_in":900}`, s.asked)
		return
	}
	s.sealed++
	if s.seal != 0 {
		w.WriteHeader(s.seal)
		return
	}
	if got := r.Header.Get("Authorization"); got == s.turnDown || !strings.HasPrefix(got, "Bearer access-") {
		w.WriteHeader(401)
		return
	}
	fmt.Fprint(w, `{"signature":{"protected":"x"}}`)
}

func system(t *testing.T) (*signIn, func() *Client, string) {
	s, dir := &signIn{t: t, seen: map[string]bool{}}, t.TempDir()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.url = srv.URL
	hook := func() *Client { // each hook is a process of its own
		c, account, err := NewSystem(srv.URL+"/", testKey, dir)
		if err != nil || !strings.HasSuffix(account, "|30313233-3435-3637-3839-616263646566") {
			t.Fatal(account, err)
		}
		s.key = &c.system.key.PublicKey
		return c
	}
	return s, hook, filepath.Join(dir, "system-access.json")
}

func seal(c *Client) error {
	_, err := c.SignHashes(context.Background(), "00", "application/x", "cert", nil, false, false, "k")
	return err
}

func age(t *testing.T, file string, by time.Duration) {
	var k kept
	raw, _ := os.ReadFile(file)
	if err := json.Unmarshal(raw, &k); err != nil {
		t.Fatal(err)
	}
	k.RenewAt, k.EndsAt = k.RenewAt.Add(-by), k.EndsAt.Add(-by)
	raw, _ = json.Marshal(k)
	_ = os.WriteFile(file, raw, 0o600)
}

func TestSystem_HooksShareOneAccess_AndTheKeyIsNeverSent(t *testing.T) {
	s, hook, file := system(t)
	for range 3 {
		if err := seal(hook()); err != nil {
			t.Fatal(err)
		}
	}
	if s.asked != 1 || s.sealed != 3 || s.leaked {
		t.Fatalf("asked %d, sealed %d, leaked %v", s.asked, s.sealed, s.leaked)
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode(), err)
	}
	age(t, file, 11*time.Minute)
	if err := seal(hook()); err != nil || s.asked != 2 {
		t.Fatal(err, s.asked)
	}
}

func TestSystem_AFailedRenewalKeepsWhatIsGood(t *testing.T) {
	s, hook, file := system(t)
	_ = seal(hook())
	age(t, file, 11*time.Minute)
	s.exchange = 503
	for range 2 { // and it is not asked again for a while
		if err := seal(hook()); err != nil {
			t.Fatal(err)
		}
	}
	if s.asked != 2 {
		t.Fatal(s.asked)
	}
	age(t, file, 5*time.Minute)
	var again *RetryableError
	if err := seal(hook()); !errors.As(err, &again) || again.Ambiguous || s.sealed != 3 {
		t.Fatal(err, s.sealed)
	}
}

func TestSystem_ARefusalIsToldAndNotRetried(t *testing.T) {
	s, hook, _ := system(t)
	s.exchange = 401
	var refusal *AuthError
	if err := seal(hook()); !errors.As(err, &refusal) || !strings.Contains(err.Error(), "disconnected") || s.sealed != 0 {
		t.Fatal(err)
	}
}

func TestSystem_AccessThatWasTurnedDownIsRenewedOnce(t *testing.T) {
	s, hook, _ := system(t)
	s.turnDown = "Bearer access-1"
	if err := seal(hook()); err != nil || s.asked != 2 || s.sealed != 2 {
		t.Fatal(err, s.asked, s.sealed)
	}
	s.seal = 401
	var refusal *AuthError
	if err := seal(hook()); !errors.As(err, &refusal) || s.sealed != 4 {
		t.Fatal(err, s.sealed)
	}
}

func TestSystem_WhatIsNotAWholeKeyIsNotUsed(t *testing.T) {
	for _, k := range []string{"sgk_", testKey[:60], testKey + "A", "SIGILL_KEY=" + testKey, "sgk_" + strings.Repeat("A", 64)} {
		if _, _, err := NewSystem("https://x", k, t.TempDir()); !IsSystemKey(k) || err == nil || strings.Contains(err.Error(), testKey[10:40]) {
			t.Errorf("%s: %v", k, err)
		}
	}
}
