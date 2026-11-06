package spool

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/transport"
)

func item(id string) transport.Item {
	ev := &contract.Event{
		SchemaVersion: contract.SchemaVersion, EventID: id, EventType: contract.EventTypeHTTPTransaction, TenantID: "t1", AgentID: "a1",
		ObservedAt: "2026-11-06T14:30:00.000Z", Direction: contract.DirectionUnknown, Mode: contract.ModePassive,
		Request: contract.Request{Method: "GET", Route: "/users/{id}"},
	}
	raw, _ := json.Marshal(ev)
	return transport.Item{Event: ev, Raw: raw}
}

func uid(n int) string { return fmt.Sprintf("123e4567-e89b-42d3-a456-%012d", n) }

func items(from, n int) []transport.Item {
	var out []transport.Item
	for i := 0; i < n; i++ {
		out = append(out, item(uid(from+i)))
	}
	return out
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func open(t *testing.T, max int64, age time.Duration) (*Spool, *clock, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "spool")
	c := &clock{t: time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)}
	s, err := Open(dir, max, age, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return s, c, dir
}

func TestRoundTripPreservesOrderAndContent(t *testing.T) {
	s, c, _ := open(t, 8<<20, time.Hour)
	if n, losses, err := s.Put(items(1, 3)); n != 3 || len(losses) != 0 || err != nil {
		t.Fatalf("%d %v %v", n, losses, err)
	}
	c.t = c.t.Add(time.Second)
	s.Put(items(10, 2))
	if f, b := s.Stats(); f != 2 || b == 0 {
		t.Fatalf("stats %d %d", f, b)
	}
	id, got, losses, ok := s.Next()
	if !ok || len(got) != 3 || len(losses) != 0 || got[0].Event.EventID != uid(1) || got[2].Event.EventID != uid(3) {
		t.Fatalf("oldest batch first: %v %d %v", ok, len(got), losses)
	}
	if string(got[0].Raw) != string(items(1, 1)[0].Raw) {
		t.Fatal("the serialised form must survive unchanged (the SaaS dedupes on it)")
	}
	if err := s.Ack(id); err != nil {
		t.Fatal(err)
	}
	_, got, _, ok = s.Next()
	if !ok || len(got) != 2 {
		t.Fatalf("second batch: %v %d", ok, len(got))
	}
	s2, _, _ := open(t, 8<<20, time.Hour)
	if _, _, _, ok := s2.Next(); ok {
		t.Fatal("a fresh spool is empty")
	}
}

func TestSurvivesRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	c := &clock{t: time.Now()}
	s, _ := Open(dir, 8<<20, time.Hour, c.now)
	s.Put(items(1, 4))
	reopened, err := Open(dir, 8<<20, time.Hour, c.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, got, _, ok := reopened.Next(); !ok || len(got) != 4 {
		t.Fatal("events must survive a process restart")
	}
}

func TestBudgetEvictsOldestAndCountsLoss(t *testing.T) {
	s, c, _ := open(t, 1<<20, time.Hour)
	big := func(from int) []transport.Item { // ~400 KiB per batch: three do not fit in 1 MiB
		var out []transport.Item
		for i := 0; i < 4; i++ {
			it := item(uid(from + i))
			it.Raw = append(it.Raw[:len(it.Raw)-1], []byte(`,"pad":"`+strings.Repeat("x", 100<<10)+`"}`)...)
			out = append(out, it)
		}
		return out
	}
	var lost int
	for b := 0; b < 3; b++ {
		c.t = c.t.Add(time.Second)
		n, losses, err := s.Put(big(b * 10))
		if err != nil || n != 4 {
			t.Fatalf("batch %d: %d %v", b, n, err)
		}
		for _, l := range losses {
			if l.Reason != ReasonFull {
				t.Fatalf("reason %s", l.Reason)
			}
			lost += l.Events
		}
	}
	if lost != 4 {
		t.Fatalf("exactly the oldest batch (4 events) must be evicted and counted, lost=%d", lost)
	}
	if _, b := s.Stats(); b > 1<<20 {
		t.Fatalf("budget exceeded: %d", b)
	}
	_, got, _, _ := s.Next()
	if got[0].Event.EventID != uid(10) {
		t.Fatalf("the oldest surviving batch should be #2, got %s", got[0].Event.EventID)
	}
	one := item(uid(99))
	one.Raw = []byte(`{"pad":"` + strings.Repeat("y", 2<<20) + `"}`)
	if n, losses, err := s.Put([]transport.Item{one}); err == nil || n != 0 || losses[0].Reason != ReasonTooBig {
		t.Fatalf("a batch larger than the budget is refused and counted: %d %v %v", n, losses, err)
	}
}

func TestExpiry(t *testing.T) {
	s, c, _ := open(t, 8<<20, time.Hour)
	s.Put(items(1, 5))
	c.t = c.t.Add(2 * time.Hour)
	_, _, losses, ok := s.Next()
	if ok || len(losses) != 1 || losses[0].Reason != ReasonExpired || losses[0].Events != 5 {
		t.Fatalf("expired telemetry is deleted and counted: %v %v", ok, losses)
	}
	if f, _ := s.Stats(); f != 0 {
		t.Fatal("expired files must be gone")
	}
}

func TestCorruptContentIsSkippedAndCounted(t *testing.T) {
	s, _, dir := open(t, 8<<20, time.Hour)
	s.Put(items(1, 3))
	name := func() string {
		es, _ := os.ReadDir(dir)
		return es[0].Name()
	}()
	raw, _ := os.ReadFile(filepath.Join(dir, name))
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	lines[2] = `{"not":"an event"}`
	lines = append(lines, "garbage")
	os.WriteFile(filepath.Join(dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	_, got, losses, ok := s.Next()
	bad := 0
	for _, l := range losses {
		if l.Reason == ReasonCorrupt {
			bad += l.Events
		}
	}
	if !ok || len(got) != 2 || bad != 2 {
		t.Fatalf("valid events are replayed, invalid ones counted: ok=%v got=%d bad=%d", ok, len(got), bad)
	}
	// a file with a bad header is dropped entirely
	os.WriteFile(filepath.Join(dir, "00000000000000000001-aaaaaaaa.batch"), []byte("nonsense\n"), 0o600)
	id, got, _, ok := s.Next()
	if !ok || strings.HasPrefix(id, "00000000000000000001") || len(got) != 2 {
		t.Fatal("a corrupt file must not block the queue")
	}
}

func TestCrashLeftoversAreCleaned(t *testing.T) {
	_, _, dir := open(t, 8<<20, time.Hour)
	os.WriteFile(filepath.Join(dir, "x.batch.tmp"), []byte("half"), 0o600)
	s, _ := Open(dir, 8<<20, time.Hour, nil)
	if _, _, _, ok := s.Next(); ok {
		t.Fatal("a temporary file is never replayable")
	}
	if _, err := os.Stat(filepath.Join(dir, "x.batch.tmp")); err == nil {
		t.Fatal("temporary leftovers must be removed")
	}
}

func TestPermissionsAndValidation(t *testing.T) {
	if _, err := Open("", 8<<20, time.Hour, nil); err == nil {
		t.Fatal("dir required")
	}
	if _, err := Open(t.TempDir(), 10, time.Hour, nil); err == nil {
		t.Fatal("budget too small")
	}
	if _, err := Open(t.TempDir(), 8<<20, 0, nil); err == nil {
		t.Fatal("age required")
	}
	s, _, dir := open(t, 8<<20, time.Hour)
	s.Put(items(1, 1))
	if runtime.GOOS != "windows" {
		es, _ := os.ReadDir(dir)
		info, _ := es[0].Info()
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("files must be 0600, got %v", info.Mode().Perm())
		}
		open2 := filepath.Join(t.TempDir(), "open")
		os.Mkdir(open2, 0o755)
		os.Chmod(open2, 0o755)
		if _, err := Open(open2, 8<<20, time.Hour, nil); err == nil {
			t.Fatal("a world-readable spool directory must be refused")
		}
	}
	if err := s.Ack("../etc/passwd"); err == nil {
		t.Fatal("ack must not accept paths")
	}
}

func TestConcurrentPutAndNext(t *testing.T) {
	s, _, _ := open(t, 64<<20, time.Hour)
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				s.Put(items(g*1000+i*5, 5))
				if id, _, _, ok := s.Next(); ok && i%3 == 0 {
					_ = s.Ack(id)
				}
			}
		}(g)
	}
	wg.Wait()
	for {
		id, got, _, ok := s.Next()
		if !ok {
			break
		}
		if len(got) != 5 {
			t.Fatalf("a batch is written atomically: got %d events", len(got))
		}
		_ = s.Ack(id)
	}
}
