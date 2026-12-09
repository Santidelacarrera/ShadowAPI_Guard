package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/spool"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/telemetry"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/transport"
)

func validItem(n int) transport.Item {
	ev := &contract.Event{
		SchemaVersion: contract.SchemaVersion, EventID: fmt.Sprintf("123e4567-e89b-42d3-a456-%012d", n), EventType: contract.EventTypeHTTPTransaction,
		TenantID: "t1", AgentID: "a1", ObservedAt: "2026-11-06T14:30:00.000Z", Direction: contract.DirectionUnknown, Mode: contract.ModePassive,
		Request: contract.Request{Method: "GET", Route: "/users/{id}"},
	}
	raw, _ := json.Marshal(ev)
	return transport.Item{Event: ev, Raw: raw}
}

// accountedWithSpool: submitted = (sent - replayed) + failed + dropped + spooled
func accountedWithSpool(t *testing.T, m *telemetry.Metrics, submitted int) {
	t.Helper()
	got := int(m.Sent.Value()) - int(m.Replayed.Value()) + int(m.Failed.Value()) + int(m.Dropped.Total()) + int(m.Spooled.Value())
	if got != submitted {
		t.Fatalf("accounting broken: sent=%d replayed=%d failed=%d dropped=%d spooled=%d, submitted=%d", m.Sent.Value(), m.Replayed.Value(),
			m.Failed.Value(), m.Dropped.Total(), m.Spooled.Value(), submitted)
	}
}

func openSpool(t *testing.T, dir string) *spool.Spool {
	t.Helper()
	s, err := spool.Open(dir, 32<<20, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func spoolOpts(s transport.Sink, m *telemetry.Metrics, sp *spool.Spool) Options {
	o := opts(s, m)
	o.Spool, o.ReplayInterval = sp, 10*time.Millisecond
	return o
}

func TestUnreachableDestinationSpoolsThenReplays(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	s := &fakeSink{fn: func(context.Context, int, transport.Batch) error {
		if down.Load() {
			return &transport.Error{Kind: transport.KindConnect, Retryable: true}
		}
		return nil
	}}
	m := telemetry.New()
	sp := openSpool(t, filepath.Join(t.TempDir(), "sp"))
	p, _ := New(spoolOpts(s, m, sp))
	p.Start(context.Background())
	for i := 0; i < 12; i++ {
		_ = p.Submit(validItem(i))
	}
	waitFor(t, "events to be spooled", func() bool { return m.Spooled.Value() == 12 })
	if m.Failed.Value() != 0 || m.Dropped.Total() != 0 {
		t.Fatalf("an outage must not lose events: failed=%d dropped=%d", m.Failed.Value(), m.Dropped.Total())
	}
	if f, _ := sp.Stats(); f == 0 {
		t.Fatal("events must be on disk")
	}
	down.Store(false) // the SaaS recovers
	waitFor(t, "replay", func() bool { return m.Replayed.Value() == 12 })
	if f, _ := sp.Stats(); f != 0 {
		t.Fatal("acknowledged batches must be removed from disk")
	}
	p.Shutdown(5 * time.Second)
	accountedWithSpool(t, m, 12)
	if s.delivered() != 12 {
		t.Fatalf("delivered %d", s.delivered())
	}
}

func TestShutdownDeadlineSpoolsInsteadOfDroppingAndASecondRunReplays(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sp")
	hang := &fakeSink{fn: func(ctx context.Context, _ int, _ transport.Batch) error {
		<-ctx.Done()
		return &transport.Error{Kind: transport.KindOther, Retryable: true, Err: ctx.Err()}
	}}
	m1 := telemetry.New()
	p1, _ := New(spoolOpts(hang, m1, openSpool(t, dir)))
	p1.Start(context.Background())
	for i := 0; i < 30; i++ {
		_ = p1.Submit(validItem(i))
	}
	p1.Shutdown(150 * time.Millisecond)
	if m1.Dropped.Total() != 0 || m1.Spooled.Value() != 30 {
		t.Fatalf("nothing may be dropped when a spool exists: dropped=%d spooled=%d", m1.Dropped.Total(), m1.Spooled.Value())
	}
	accountedWithSpool(t, m1, 30)

	// the process "restarts": a new pipeline over the same directory delivers what was left behind
	ok := &fakeSink{}
	m2 := telemetry.New()
	p2, _ := New(spoolOpts(ok, m2, openSpool(t, dir)))
	p2.Start(context.Background())
	waitFor(t, "replay after restart", func() bool { return ok.delivered() == 30 })
	p2.Shutdown(time.Second)
	if m2.Replayed.Value() != 30 {
		t.Fatalf("replayed %d", m2.Replayed.Value())
	}
}

func TestPermanentErrorsAreNotSpooled(t *testing.T) {
	s := &fakeSink{fn: func(context.Context, int, transport.Batch) error {
		return &transport.Error{Kind: transport.KindStatus, Status: 400}
	}}
	m := telemetry.New()
	sp := openSpool(t, filepath.Join(t.TempDir(), "sp"))
	p, _ := New(spoolOpts(s, m, sp))
	p.Start(context.Background())
	for i := 0; i < 5; i++ {
		_ = p.Submit(validItem(i))
	}
	p.Shutdown(5 * time.Second)
	if m.Failed.Value() != 5 || m.Spooled.Value() != 0 {
		t.Fatalf("a batch the destination refuses must not be kept: failed=%d spooled=%d", m.Failed.Value(), m.Spooled.Value())
	}
	accountedWithSpool(t, m, 5)
}

func TestReplayDropsBatchesTheDestinationRefusesForGood(t *testing.T) {
	sp := openSpool(t, filepath.Join(t.TempDir(), "sp"))
	sp.Put([]transport.Item{validItem(1), validItem(2)})
	s := &fakeSink{fn: func(context.Context, int, transport.Batch) error {
		return &transport.Error{Kind: transport.KindStatus, Status: 422}
	}}
	m := telemetry.New()
	p, _ := New(spoolOpts(s, m, sp))
	p.Start(context.Background())
	waitFor(t, "rejected batch to be discarded", func() bool { return m.SpoolLost.With("rejected").Value() == 2 })
	p.Shutdown(time.Second)
	if f, _ := sp.Stats(); f != 0 {
		t.Fatal("a refused batch must not be retried forever")
	}
}

func TestReplayKeepsBatchesWhileCredentialsOrNetworkFail(t *testing.T) {
	sp := openSpool(t, filepath.Join(t.TempDir(), "sp"))
	sp.Put([]transport.Item{validItem(1)})
	s := &fakeSink{fn: func(context.Context, int, transport.Batch) error {
		return &transport.Error{Kind: transport.KindAuth, Status: 401}
	}}
	m := telemetry.New()
	p, _ := New(spoolOpts(s, m, sp))
	p.Start(context.Background())
	waitFor(t, "a few replay attempts", func() bool { return s.calls.Load() >= 3 })
	p.Shutdown(time.Second)
	if f, _ := sp.Stats(); f != 1 || m.SpoolLost.Total() != 0 || m.Replayed.Value() != 0 {
		t.Fatal("an expired credential must not destroy the backlog")
	}
}

func TestSpoolFullIsCountedNotSilent(t *testing.T) {
	sp, err := spool.Open(filepath.Join(t.TempDir(), "sp"), 1<<20, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSink{fn: func(context.Context, int, transport.Batch) error {
		return &transport.Error{Kind: transport.KindConnect, Retryable: true}
	}}
	m := telemetry.New()
	o := spoolOpts(s, m, sp)
	o.BatchMaxEvents = 1
	p, _ := New(o)
	p.Start(context.Background())
	big := func(n int) transport.Item {
		it := validItem(n)
		pad := make([]byte, 300<<10)
		for i := range pad {
			pad[i] = 'x'
		}
		it.Raw = append(it.Raw[:len(it.Raw)-1], []byte(`,"pad":"`+string(pad)+`"}`)...)
		return it
	}
	for i := 0; i < 8; i++ {
		_ = p.Submit(big(i))
	}
	waitFor(t, "all events to be spooled once", func() bool { return m.Spooled.Value() == 8 })
	p.Shutdown(time.Second)
	if m.SpoolLost.With("full").Value() == 0 {
		t.Fatal("evictions made to respect the disk budget must be counted")
	}
	if _, b := sp.Stats(); b > 1<<20 {
		t.Fatalf("budget exceeded: %d", b)
	}
}
