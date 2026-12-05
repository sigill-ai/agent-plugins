package sigill

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func mcpServer(t *testing.T, answers []func(w http.ResponseWriter)) (*httptest.Server, *[]map[string]any) {
	var bodies []map[string]any
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var b map[string]any
		_ = json.Unmarshal(raw, &b)
		bodies = append(bodies, b)
		answers[min(n, len(answers)-1)](w)
		n++
	}))
	t.Cleanup(srv.Close)
	return srv, &bodies
}

func toolErr(sc string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"isError":true,"structuredContent":` + sc + `}}`))
	}
}

func TestMCPSeal_SendsTheKey_AndRepeatsOnlyUnknownOutcomes(t *testing.T) {
	cases := []struct {
		name      string
		sc        string
		retryable bool
		amb       bool
	}{
		{"in_progress", `{"error":"idempotency_in_progress","status":409,"retryable":true,"retryAfterSeconds":2}`, true, true},
		{"seal_failed_503", `{"error":"seal_failed","status":503,"retryable":true}`, true, true},
		{"reused", `{"error":"idempotency_key_reused","status":409,"retryable":false}`, false, false},
		{"quota", `{"error":"agent_evidence_quota_exceeded","status":402,"retryable":false}`, false, false},
		{"forbidden", `{"error":"seal_failed","status":403,"retryable":false}`, false, false},
		{"rate", `{"error":"seal_failed","status":429,"retryable":true}`, true, false},
	}
	for _, c := range cases {
		srv, bodies := mcpServer(t, []func(http.ResponseWriter){toolErr(c.sc)})
		m := NewMCP(srv.URL, "tok")
		_, err := m.SignHashes(context.Background(), "ab", "ct", "cert", nil, true, false, "sigill-agent:ab")
		var re *RetryableError
		got := errors.As(err, &re)
		if got != c.retryable || (got && re.Ambiguous != c.amb) {
			t.Errorf("%s: err=%T %v retryable=%v", c.name, err, err, got)
		}
		args := (*bodies)[0]["params"].(map[string]any)["arguments"].(map[string]any)
		if args["idempotency_key"] != "sigill-agent:ab" {
			t.Errorf("%s: no key in args", c.name)
		}
		// unkeyed: never Retryable unless throttled
		_, err = m.SignHashes(context.Background(), "ab", "ct", "cert", nil, true, false, "")
		if errors.As(err, &re) && re.Ambiguous {
			t.Errorf("%s: unkeyed became ambiguous-retryable", c.name)
		}
		args2 := (*bodies)[1]["params"].(map[string]any)["arguments"].(map[string]any)
		if _, ok := args2["idempotency_key"]; ok {
			t.Errorf("%s: unkeyed sent a key", c.name)
		}
	}
}

func TestRESTSeal_RepeatsOnlyUnknownOutcomes(t *testing.T) {
	for _, c := range []struct {
		code  int
		body  string
		retry bool
	}{{409, `{"code":"idempotency_key_reused"}`, false}, {409, `{"code":"idempotency_in_progress"}`, true}, {502, ``, true}, {422, `{}`, false}, {403, ``, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Idempotency-Key") != "sigill-agent:ab" {
				t.Errorf("no header")
			}
			w.WriteHeader(c.code)
			w.Write([]byte(c.body))
		}))
		_, err := New(srv.URL, "k").SignHashes(context.Background(), "ab", "ct", "cert", nil, true, false, "sigill-agent:ab")
		var re *RetryableError
		if errors.As(err, &re) != c.retry {
			t.Errorf("%d %s: %v", c.code, c.body, err)
		}
		srv.Close()
	}
}
