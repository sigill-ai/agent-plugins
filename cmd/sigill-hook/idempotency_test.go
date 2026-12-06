package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Every seal carries the artifact's idempotency key (common rules §6.2). An outcome that is unknown — a 503, or an
// answer lost after the seal was recorded — is repeated with the same key and the same request, and the run goes on
// with the seal the service recorded, never a second one.
func TestAnAmbiguousSeal_IsRepeatedWithItsKey_AndTheRunGoesOn(t *testing.T) {
	for _, mode := range []string{"503once", "lost"} {
		t.Run(mode, func(t *testing.T) {
			fake := &fakeSigill{}
			srv := httptest.NewServer(http.HandlerFunc(fake.handler))
			defer srv.Close()
			rec := newRec(t, srv.URL, nil)
			sid := "e1000000-0000-4000-8000-00000000000" + map[string]string{"503once": "1", "lost": "2"}[mode]
			mustHook(t, rec, input{SessionID: sid, HookEventName: "SessionStart", Source: "startup", Cwd: t.TempDir()})
			fake.failNext(1, mode) // the next seal request
			mustHook(t, rec, input{SessionID: sid, HookEventName: "Stop", LastAssistantMessage: "done"})

			run, _ := rec.store.Current(sid)
			if run.Broken != "" {
				t.Fatalf("the run broke: %s", run.Broken)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			n := len(fake.keys)
			i := -1
			for j := 0; j+1 < n; j++ {
				if fake.keys[j] == fake.keys[j+1] {
					i = j
				}
			}
			if i < 0 {
				t.Fatalf("no repeat with the same key: %v", fake.keys)
			}
			for _, k := range fake.keys {
				if !strings.HasPrefix(k, "sigill-agent:") {
					t.Fatalf("a seal without its key: %q", k)
				}
			}
			if a, b := fake.requests[i], fake.requests[i+1]; a["envelopeHashHex"] != b["envelopeHashHex"] {
				t.Fatal("the repeat is not the same request")
			}
		})
	}
}

// A seal the service refuses outright is not repeated: the run stops, as before.
func TestARefusedSeal_IsNotRepeated(t *testing.T) {
	fake := &fakeSigill{}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	rec := newRec(t, srv.URL, nil)
	sid := "e2000000-0000-4000-8000-000000000001"
	mustHook(t, rec, input{SessionID: sid, HookEventName: "SessionStart", Source: "startup", Cwd: t.TempDir()})
	before := fake.count()
	fake.failNext(1, "refuse")
	_, _ = hook(t, rec, input{SessionID: sid, HookEventName: "Stop", LastAssistantMessage: "done"})
	if fake.count() != before+1 {
		t.Fatalf("%d requests for one refused seal", fake.count()-before)
	}
	if run, _ := rec.store.Current(sid); run.Broken == "" {
		t.Fatal("a refused seal must stop the run")
	}
}
