package sigill

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A system's own key, made under Connections in Sigill: "sgk_" and the base64url of the system's id (16 bytes) and a
// P-256 private key (32 bytes). It is never sent. Each short request signed with it (RFC 7523) gives access for some
// minutes, which is kept in a private file, because every hook is a process of its own.

const systemPrefix = "sgk_"

// IsSystemKey is also true when something was pasted along with the key: that is told as not a whole key, and never sent
// as if it were an API key.
func IsSystemKey(key string) bool { return strings.Contains(key, systemPrefix) }

type systemAccess struct {
	id, issuer, file string
	key              *ecdsa.PrivateKey
	http             *http.Client
}

// kept is the access as it lies in the file, for the system and the server it was given for.
type kept struct {
	System, Issuer, Token string
	RenewAt, EndsAt       time.Time
}

// NewSystem is the REST client signed in with a system's own key. dir is the plugin's private data directory.
func NewSystem(baseURL, key, dir string) (*Client, string, error) {
	notWhole := errors.New("SIGILL_KEY is not a whole key. Copy it again, or make a new one under Connections in Sigill")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(key, systemPrefix))
	if err != nil || len(raw) != 48 || !strings.HasPrefix(key, systemPrefix) {
		return nil, "", notWhole
	}
	private, err := ecdh.P256().NewPrivateKey(raw[16:])
	if err != nil {
		return nil, "", notWhole
	}
	xy := private.PublicKey().Bytes()[1:]
	h := hex.EncodeToString(raw[:16])
	c := New(baseURL, "")
	c.system = &systemAccess{
		id: h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], issuer: c.BaseURL,
		file: filepath.Join(dir, "system-access.json"), http: c.HTTP,
		key: &ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xy[:32]), Y: new(big.Int).SetBytes(xy[32:])},
			D:         new(big.Int).SetBytes(raw[16:]),
		},
	}
	return c, "system|" + c.BaseURL + "|" + c.system.id, nil
}

// token gives access to call with: the kept one while it is good, else a new one. refused is a token Sigill just
// turned down, which is not used again. Two hooks that renew at the same time each get their own, and both are good.
func (s *systemAccess) token(ctx context.Context, refused string) (string, error) {
	var k kept
	if raw, err := os.ReadFile(s.file); err == nil {
		_ = json.Unmarshal(raw, &k)
	}
	now := time.Now()
	good := k.System == s.id && k.Issuer == s.issuer && k.Token != "" && k.Token != refused && now.Before(k.EndsAt)
	if good && now.Before(k.RenewAt) {
		return k.Token, nil
	}
	ask := ctx
	if good { // still good: a renewal that hangs must leave time for the call itself
		short, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		ask = short
	}
	t, err := s.exchange(ask)
	if err == nil {
		s.keep(*t)
		return t.Token, nil
	}
	var refusal *AuthError
	if good && !errors.As(err, &refusal) {
		k.RenewAt = now.Add(30 * time.Second)
		s.keep(k)
		return k.Token, nil
	}
	return "", err
}

func (s *systemAccess) exchange(ctx context.Context) (*kept, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return nil, err
	}
	claims, _ := json.Marshal(map[string]any{
		"iss": s.id, "sub": s.id, "aud": s.issuer, "jti": hex.EncodeToString(jti), "exp": time.Now().Add(150 * time.Second).Unix(),
	})
	b64 := base64.RawURLEncoding.EncodeToString
	signed := b64([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + b64(claims)
	sum := sha256.Sum256([]byte(signed))
	r, v, err := ecdsa.Sign(rand.Reader, s.key, sum[:])
	if err != nil {
		return nil, err
	}
	signed += "." + b64(append(r.FillBytes(make([]byte, 32)), v.FillBytes(make([]byte, 32))...))

	form := url.Values{
		"grant_type": {"client_credentials"}, "client_id": {s.id},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {signed},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.issuer+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "sigill-claude-code/"+Version)
	now := time.Now()
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, &RetryableError{Err: fmt.Errorf("Sigill could not be reached for access: %w", err), After: time.Second}
	}
	defer resp.Body.Close()
	var a struct {
		Token   string `json:"access_token"`
		Seconds int    `json:"expires_in"`
		Why     string `json:"error_description"`
	}
	broken := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&a)
	switch {
	case resp.StatusCode == 200 && broken == nil && a.Token != "" && a.Seconds > 0:
		life := time.Duration(a.Seconds) * time.Second
		return &kept{System: s.id, Issuer: s.issuer, Token: a.Token, RenewAt: now.Add(life * 2 / 3), EndsAt: now.Add(life)}, nil
	case resp.StatusCode == 400 || resp.StatusCode == 401 || resp.StatusCode == 403:
		if a.Why == "" {
			a.Why = "Sigill does not take this key"
		}
		return nil, &AuthError{fmt.Errorf("%.300s", a.Why)}
	}
	return nil, &RetryableError{Err: fmt.Errorf("Sigill gave no access (%d)", resp.StatusCode), After: retryAfter(resp.Header)}
}

// keep is best effort: without the file, every hook asks for its own access.
func (s *systemAccess) keep(k kept) {
	raw, _ := json.Marshal(k)
	f, err := os.CreateTemp(filepath.Dir(s.file), ".system-access-*") // 0600
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if f.Close() == nil && err == nil {
		_ = os.Rename(f.Name(), s.file)
	}
}

// send makes the call with the API key, or with the system's access: renewed once when Sigill turns it down.
func (c *Client) send(req *http.Request) (*http.Response, error) {
	req.Header.Set("User-Agent", "sigill-claude-code/"+Version)
	if c.system == nil {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
		return c.HTTP.Do(req)
	}
	refused := ""
	for {
		token, err := c.system.token(req.Context(), refused)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := c.HTTP.Do(req)
		if err != nil || resp.StatusCode != http.StatusUnauthorized || refused != "" {
			return resp, err
		}
		resp.Body.Close()
		refused = token
		if req.GetBody != nil {
			if req.Body, err = req.GetBody(); err != nil {
				return nil, err
			}
		}
	}
}
