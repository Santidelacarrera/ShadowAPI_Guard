package pipeline

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/telemetry"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/transport"
)

type fakeSink struct {
	mu      sync.Mutex
	batches [][]string // event raw payloads per successful batch
	ids     []string   // batch ids of every attempt
	calls   atomic.Int32
	fn      func(ctx context.Context, attempt int, b transport.Batch) error
}

func (f *fakeSink) Name() string { return "fake" }

func (f *fakeSink) Send(ctx context.Context, b transport.Batch) error {
	attempt := int(f.calls.Add(1))
	f.mu.Lock()
	f.ids = append(f.ids, b.ID)
	f.mu.Unlock()
	if f.fn != nil {
		if err := f.fn(ctx, attempt, b); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var raws []string
	for _, it := range b.Items {
		raws = append(raws, string(it.Raw))
	}
	f.batches = append(f.batches, raws)
	return nil
}

func (f *fakeSink) delivered() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, b := range f.batches {
		n += len(b)
	}
	return n
}

func item(n int) transport.Item { return transport.Item{Raw: bytes.Repeat([]byte("x"), n)} }

func opts(s transport.Sink, m *telemetry.Metrics) Options {
	return Options{QueueSize: 100, Workers: 1, BatchMaxEvents: 10, BatchMaxBytes: 1 << 20, FlushInterval: 10 * time.Millisecond,
		MaxAttempts: 4, BackoffBase: time.Millisecond, BackoffMax: 4 * time.Millisecond, Sink: s, Metrics: m,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Jitter: func(time.Duration) time.Duration { return 0 }}
}

func start(t *testing.T, o Options) *Pipeline {
	t.Helper()
	p, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	p.Start(context.Background())
	return p
}

// accounted asserts the central invariant: every submitted event is sent, failed or dropped.
func accounted(t *testing.T, m *telemetry.Metrics, submitted int) {
	t.Helper()
	got := int(m.Sent.Value()) + int(m.Failed.Value()) + int(m.Dropped.Total())
	if got != submitted {
		t.Fatalf("accounting broken: sent=%d failed=%d dropped=%d, submitted=%d", m.Sent.Value(), m.Failed.Value(), m.Dropped.Total(), submitted)
	}
}

func TestOptionsAreValidated(t *testing.T) {
	m := telemetry.New()
	good := opts(&fakeSink{}, m)
	for name, mut := range map[string]func(*Options){
		"no sink": func(o *Options) { o.Sink = nil }, "no metrics": func(o *Options) { o.Metrics = nil },
		"queue": func(o *Options) { o.QueueSize = 0 }, "workers": func(o *Options) { o.Workers = 0 },
		"attempts": func(o *Options) { o.MaxAttempts = 0 }, "flush": func(o *Options) { o.FlushInterval = 0 },
		"backoff": func(o *Options) { o.BackoffMax = 0 },
	} {
		o := good
		mut(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestBatchingByCountAndPartialFlush(t *testing.T) {
	s, m := &fakeSink{}, telemetry.New()
	p := start(t, opts(s, m))
	for i := 0; i < 25; i++ {
		if err := p.Submit(item(5)); err != nil {
			t.Fatal(err)
		}
	}
	if lost := p.Shutdown(5 * time.Second); lost != 0 {
		t.Fatalf("lost %d", lost)
	}
	if s.delivered() != 25 || m.Sent.Value() != 25 {
		t.Fatalf("delivered=%d sent=%d", s.delivered(), m.Sent.Value())
	}
	for _, b := range s.batches {
		if len(b) > 10 {
			t.Fatalf("batch of %d exceeds limit", len(b))
		}
	}
	accounted(t, m, 25)
}

func TestBatchingByBytes(t *testing.T) {
	s, m := &fakeSink{}, telemetry.New()
	o := opts(s, m)
	o.BatchMaxBytes = 100
	p := start(t, o)
	for i := 0; i < 10; i++ {
		_ = p.Submit(item(40))
	}
	p.Shutdown(5 * time.Second)
	for _, b := range s.batches {
		if len(b) > 3 { // 40+40+40 >= 100 closes the batch
			t.Fatalf("byte limit ignored: batch of %d", len(b))
		}
	}
	accounted(t, m, 10)
}

func TestTimedFlushOfPartialBatch(t *testing.T) {
	s, m := &fakeSink{}, telemetry.New()
	p := start(t, opts(s, m))
	defer p.Shutdown(time.Second)
	_ = p.Submit(item(1))
	deadline := time.Now().Add(2 * time.Second)
	for s.delivered() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.delivered() != 1 {
		t.Fatal("a single event must be flushed by the timer, not wait for a full batch")
	}
}

func TestSubmitNeverBlocksAndOverflowIsCounted(t *testing.T) {
	gate := make(chan struct{})
	s := &fakeSink{fn: func(ctx context.Context, _ int, _ transport.Batch) error { <-gate; return nil }}
	m := telemetry.New()
	o := opts(s, m)
	o.QueueSize, o.BatchMaxEvents = 3, 2
	p := start(t, o)

	done := make(chan struct{})
	accepted, rejected := 0, 0
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			if err := p.Submit(item(1)); err == nil {
				accepted++
			} else if errors.Is(err, ErrQueueFull) {
				rejected++
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Submit blocked while the destination was stalled")
	}
	if rejected == 0 || m.Dropped.With(DropQueueFull).Value() != uint64(rejected) {
		t.Fatalf("overflow must be counted: rejected=%d metric=%d", rejected, m.Dropped.With(DropQueueFull).Value())
	}
	if d := p.Depth(); d > 3+2 {
		t.Fatalf("memory bound violated: depth %d", d)
	}
	close(gate)
	p.Shutdown(5 * time.Second)
	if int(m.Sent.Value()) != accepted {
		t.Fatalf("every accepted event must be delivered: accepted=%d sent=%d", accepted, m.Sent.Value())
	}
	accounted(t, m, 200)
}

func TestRetriesWithSameBatchIDThenSucceeds(t *testing.T) {
	s := &fakeSink{fn: func(_ context.Context, attempt int, _ transport.Batch) error {
		if attempt <= 3 {
			return &transport.Error{Kind: transport.KindStatus, Status: 503, Retryable: true}
		}
		return nil
	}}
	m := telemetry.New()
	p := start(t, opts(s, m))
	for i := 0; i < 5; i++ {
		_ = p.Submit(item(1))
	}
	p.Shutdown(5 * time.Second)
	if m.Retries.Value() != 3 || m.Sent.Value() != 5 || m.Failed.Value() != 0 {
		t.Fatalf("retries=%d sent=%d failed=%d", m.Retries.Value(), m.Sent.Value(), m.Failed.Value())
	}
	if m.TransportErrors.With("status").Value() != 3 {
		t.Fatal("transport errors not counted")
	}
	for _, id := range s.ids[1:] {
		if id != s.ids[0] {
			t.Fatal("batch id (idempotency key) must not change between attempts")
		}
	}
	accounted(t, m, 5)
}

func TestPermanentErrorsAreNotRetried(t *testing.T) {
	s := &fakeSink{fn: func(context.Context, int, transport.Batch) error {
		return &transport.Error{Kind: transport.KindAuth, Status: 401}
	}}
	m := telemetry.New()
	p := start(t, opts(s, m))
	for i := 0; i < 4; i++ {
		_ = p.Submit(item(1))
	}
	p.Shutdown(5 * time.Second)
	if s.calls.Load() != 1 || m.Retries.Value() != 0 || m.Failed.Value() != 4 || m.TransportErrors.With("auth").Value() != 1 {
		t.Fatalf("calls=%d retries=%d failed=%d", s.calls.Load(), m.Retries.Value(), m.Failed.Value())
	}
	accounted(t, m, 4)
}

func TestRetriesAreBounded(t *testing.T) {
	s := &fakeSink{fn: func(context.Context, int, transport.Batch) error {
		return &transport.Error{Kind: transport.KindConnect, Retryable: true}
	}}
	m := telemetry.New()
	p := start(t, opts(s, m)) // MaxAttempts = 4
	for i := 0; i < 3; i++ {
		_ = p.Submit(item(1))
	}
	p.Shutdown(5 * time.Second)
	if s.calls.Load() != 4 || m.Retries.Value() != 3 || m.Failed.Value() != 3 {
		t.Fatalf("calls=%d retries=%d failed=%d", s.calls.Load(), m.Retries.Value(), m.Failed.Value())
	}
	accounted(t, m, 3)
}

func TestUntypedSinkErrorsAreRetried(t *testing.T) {
	s := &fakeSink{fn: func(_ context.Context, attempt int, _ transport.Batch) error {
		if attempt == 1 {
			return errors.New("boom")
		}
		return nil
	}}
	m := telemetry.New()
	p := start(t, opts(s, m))
	_ = p.Submit(item(1))
	p.Shutdown(5 * time.Second)
	if m.Sent.Value() != 1 || m.TransportErrors.With("other").Value() != 1 {
		t.Fatal("unclassified errors should be retried and counted as other")
	}
}

func TestBackoffGrowsAndIsCapped(t *testing.T) {
	m := telemetry.New()
	o := opts(&fakeSink{}, m)
	o.BackoffBase, o.BackoffMax = 100*time.Millisecond, 800*time.Millisecond
	o.Jitter = func(max time.Duration) time.Duration { return max - 1 } // worst case jitter
	p, _ := New(o)
	prev := time.Duration(0)
	for attempt := 1; attempt <= 8; attempt++ {
		d := p.backoff(attempt)
		if d < o.BackoffBase || d > o.BackoffMax || d < prev {
			t.Fatalf("attempt %d: %v (prev %v)", attempt, d, prev)
		}
		prev = d
	}
	if prev != o.BackoffMax {
		t.Fatalf("cap not reached: %v", prev)
	}
	o.Jitter = nil
	p, _ = New(o)
	for i := 0; i < 200; i++ {
		if d := p.backoff(3); d < o.BackoffBase || d > 400*time.Millisecond {
			t.Fatalf("real jitter out of bounds: %v", d)
		}
	}
}

func TestShutdownDrainsPendingEvents(t *testing.T) {
	s := &fakeSink{fn: func(context.Context, int, transport.Batch) error { time.Sleep(5 * time.Millisecond); return nil }}
	m := telemetry.New()
	o := opts(s, m)
	o.Workers = 3
	p := start(t, o)
	for i := 0; i < 60; i++ {
		_ = p.Submit(item(1))
	}
	if lost := p.Shutdown(10 * time.Second); lost != 0 || s.delivered() != 60 {
		t.Fatalf("lost=%d delivered=%d", lost, s.delivered())
	}
	accounted(t, m, 60)
}

func TestShutdownDeadlineAccountsForUndelivered(t *testing.T) {
	s := &fakeSink{fn: func(ctx context.Context, _ int, _ transport.Batch) error {
		<-ctx.Done()
		return &transport.Error{Kind: transport.KindOther, Retryable: true, Err: ctx.Err()}
	}}
	m := telemetry.New()
	p := start(t, opts(s, m))
	for i := 0; i < 40; i++ {
		_ = p.Submit(item(1))
	}
	begin := time.Now()
	lost := p.Shutdown(150 * time.Millisecond)
	if time.Since(begin) > 3*time.Second {
		t.Fatal("shutdown overran its deadline")
	}
	if lost != 40 || m.Dropped.With(DropShutdown).Value() != 40 || m.Sent.Value() != 0 {
		t.Fatalf("lost=%d dropped(shutdown)=%d sent=%d", lost, m.Dropped.With(DropShutdown).Value(), m.Sent.Value())
	}
	accounted(t, m, 40)
}

func TestSubmitAfterShutdownIsRejectedAndCounted(t *testing.T) {
	m := telemetry.New()
	p := start(t, opts(&fakeSink{}, m))
	p.Shutdown(time.Second)
	if err := p.Submit(item(1)); !errors.Is(err, ErrClosed) {
		t.Fatalf("err = %v", err)
	}
	if m.Dropped.With(DropClosed).Value() != 1 {
		t.Fatal("rejection not counted")
	}
	p.Shutdown(time.Second) // idempotent, must not panic
}

func TestShutdownWithoutStart(t *testing.T) {
	m := telemetry.New()
	p, _ := New(opts(&fakeSink{}, m))
	_ = p.Submit(item(1))
	if lost := p.Shutdown(time.Second); lost != 1 || m.Dropped.With(DropShutdown).Value() != 1 {
		t.Fatalf("lost=%d", lost)
	}
}

func TestHardStopInterruptsBackoff(t *testing.T) {
	s := &fakeSink{fn: func(context.Context, int, transport.Batch) error {
		return &transport.Error{Kind: transport.KindConnect, Retryable: true}
	}}
	m := telemetry.New()
	o := opts(s, m)
	o.BackoffBase, o.BackoffMax, o.MaxAttempts = time.Hour, time.Hour, 10
	p, _ := New(o)
	ctx, cancel := context.WithCancel(context.Background())
	p.Start(ctx)
	_ = p.Submit(item(1))
	deadline := time.Now().Add(2 * time.Second)
	for m.Retries.Value() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel() // worker sleeps an hour in backoff: it must wake up and account the event
	begin := time.Now()
	p.Shutdown(5 * time.Second)
	if time.Since(begin) > 2*time.Second {
		t.Fatal("a cancelled context must interrupt the backoff wait")
	}
	accounted(t, m, 1)
}

func TestConcurrentSubmittersAccountingAndRace(t *testing.T) {
	s := &fakeSink{}
	m := telemetry.New()
	o := opts(s, m)
	o.QueueSize, o.Workers = 64, 4
	p := start(t, o)
	const goroutines, each = 16, 500
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				_ = p.Submit(item(8))
			}
		}()
	}
	wg.Wait()
	p.Shutdown(10 * time.Second)
	accounted(t, m, goroutines*each)
	if int(m.Sent.Value()) != s.delivered() {
		t.Fatalf("sent metric %d != delivered %d", m.Sent.Value(), s.delivered())
	}
}

func TestSubmitRacingWithShutdownNeverPanics(t *testing.T) {
	m := telemetry.New()
	p := start(t, opts(&fakeSink{}, m))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				_ = p.Submit(item(1)) // must not panic with "send on closed channel"
			}
		}()
	}
	time.Sleep(2 * time.Millisecond)
	p.Shutdown(5 * time.Second)
	wg.Wait()
	accounted(t, m, 8*2000)
}

func TestNoGoroutineLeakAfterShutdown(t *testing.T) {
	runtime.GC()
	before := runtime.NumGoroutine()
	for i := 0; i < 5; i++ {
		m := telemetry.New()
		o := opts(&fakeSink{}, m)
		o.Workers = 4
		p := start(t, o)
		_ = p.Submit(item(1))
		p.Shutdown(time.Second)
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines leaked: before=%d after=%d", before, after)
	}
}

func TestMetricsExposeQueueState(t *testing.T) {
	m := telemetry.New()
	p, _ := New(opts(&fakeSink{}, m))
	_ = p.Submit(item(1))
	var out strings.Builder
	_, _ = m.WriteTo(&out)
	if !strings.Contains(out.String(), "shadowapi_agent_buffer_events 1") ||
		!strings.Contains(out.String(), "shadowapi_agent_buffer_capacity_events 100") {
		t.Fatalf("metrics missing queue gauges:\n%s", out.String())
	}
}
