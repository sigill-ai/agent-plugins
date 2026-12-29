package state

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The log never grows without end: past maxLog the oldest lines go, whole lines stay, and the newest is there.
func TestAppendLog_KeepsTheEndWhenItGrowsTooLong(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	p := filepath.Join(s.Dir, "sigill-hook.log")
	line := strings.Repeat("x", 99) + "\n"
	if err := os.WriteFile(p, []byte(strings.Repeat(line, maxLog/100+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	s.AppendLog("the newest line")
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > keepLog || len(got) < keepLog-200 {
		t.Fatalf("%d bytes left", len(got))
	}
	if !bytes.HasPrefix(got, []byte(line)) || !bytes.HasSuffix(got, []byte(line+"the newest line\n")) {
		t.Fatal("a cut line, or the newest line is gone")
	}
	s.AppendLog("one more")
	if again, _ := os.ReadFile(p); len(again) != len(got)+len("one more\n") {
		t.Fatalf("a short log was trimmed: %d", len(again))
	}
}

// Hooks write at the same time, also while the log is being trimmed: no new line is lost.
func TestAppendLog_LosesNoNewLineWhileTrimming(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	p := filepath.Join(s.Dir, "sigill-hook.log")
	for round := 0; round < 20; round++ {
		if err := os.WriteFile(p, bytes.Repeat([]byte("old\n"), maxLog/4+1), 0o600); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); s.AppendLog("new") }()
		}
		wg.Wait()
		if got, _ := os.ReadFile(p); bytes.Count(got, []byte("new\n")) != 8 || len(got) > 2*keepLog {
			t.Fatalf("round %d: %d of 8 lines, %d bytes", round, bytes.Count(got, []byte("new\n")), len(got))
		}
	}
}
