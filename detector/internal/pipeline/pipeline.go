// Package pipeline moves events from capture to a transport.Sink without ever blocking
// the capture path and without unbounded memory:
//
//   - Submit never blocks: when the buffer is full the event is dropped AND counted.
//   - A fixed pool of workers batches events and delivers them with bounded retries,
//     exponential backoff and full jitter.
//   - Shutdown stops intake, drains what it can until a deadline, and accounts for
//     whatever is left. Nothing is lost silently.
//
// There is deliberately no on-disk spool in this phase: events buffered in memory are
// lost if the process is killed (not on an orderly shutdown). See docs/AUDIT_PHASE0.md.
package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/telemetry"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/transport"
)

// Drop reasons (metric label values).
const (
	DropQueueFull = "queue_full"
	DropClosed    = "closed"
	DropShutdown  = "shutdown"
)

// Submit errors.
var (
	ErrQueueFull = errors.New("pipeline: buffer full, event dropped")
	ErrClosed    = errors.New("pipeline: shutting down, event dropped")
)

// Options configures a Pipeline.
type Options struct {
	QueueSize      int
	Workers        int
	BatchMaxEvents int
	BatchMaxBytes  int
	FlushInterval  time.Duration
	MaxAttempts    int
	BackoffBase    time.Duration
	BackoffMax     time.Duration

	Sink    transport.Sink
	Metrics *telemetry.Metrics
	Log     *slog.Logger

	// Jitter returns a duration in [0, max). Injectable for tests.
	Jitter func(max time.Duration) time.Duration
	NewID  func() string
}

// Pipeline is safe for concurrent Submit calls.
type Pipeline struct {
	o     Options
	queue chan transport.Item

	mu     sync.RWMutex // guards closed vs. sends on queue
	closed bool

	inflight        atomic.Int64
	droppedInFlight atomic.Int64 // events abandoned while a worker held them (hard stop)
	started         bool
	cancel          context.CancelFunc
	wg              sync.WaitGroup
}

// New validates options. It does not start any goroutine.
func New(o Options) (*Pipeline, error) {
	switch {
	case o.Sink == nil || o.Metrics == nil:
		return nil, errors.New("pipeline: sink and metrics are required")
	case o.QueueSize < 1 || o.Workers < 1 || o.BatchMaxEvents < 1 || o.BatchMaxBytes < 1 || o.MaxAttempts < 1:
		return nil, errors.New("pipeline: queue, workers, batch limits and attempts must be positive")
	case o.FlushInterval <= 0 || o.BackoffBase <= 0 || o.BackoffMax < o.BackoffBase:
		return nil, errors.New("pipeline: invalid flush/backoff durations")
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Jitter == nil {
		o.Jitter = func(max time.Duration) time.Duration {
			if max <= 0 {
				return 0
			}
			return rand.N(max)
		}
	}
	if o.NewID == nil {
		o.NewID = contract.NewID
	}
	p := &Pipeline{o: o, queue: make(chan transport.Item, o.QueueSize)}
	o.Metrics.BindQueue(p.Depth, o.QueueSize)
	return p, nil
}

// Depth is the number of events waiting or being delivered.
func (p *Pipeline) Depth() int { return len(p.queue) + int(p.inflight.Load()) }

// Start launches the workers. The context is the hard-stop signal: when it is cancelled
// workers abandon retries immediately and account the events as dropped. Orderly
// shutdown does not need it; call Shutdown.
func (p *Pipeline) Start(ctx context.Context) {
	ctx, p.cancel = context.WithCancel(ctx)
	p.started = true
	for i := 0; i < p.o.Workers; i++ {
		p.wg.Add(1)
		go p.worker(ctx)
	}
}

// Submit enqueues without blocking. A nil error means the event is buffered, not delivered.
func (p *Pipeline) Submit(it transport.Item) error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		p.o.Metrics.Dropped.With(DropClosed).Inc()
		return ErrClosed
	}
	select {
	case p.queue <- it:
		return nil
	default:
		p.o.Metrics.Dropped.With(DropQueueFull).Inc()
		return ErrQueueFull
	}
}

// Shutdown stops accepting events, waits until the buffer is delivered or the timeout
// expires, then cancels in-flight retries and counts what remains as dropped. It returns
// the number of events that could not be delivered. It is safe to call more than once.
func (p *Pipeline) Shutdown(timeout time.Duration) (undelivered int) {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.queue)
	}
	p.mu.Unlock()
	if !p.started {
		return p.countRemaining()
	}
	done := make(chan struct{})
	go func() { p.wg.Wait(); close(done) }()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		p.cancel()
		<-done
	}
	p.cancel()
	return p.countRemaining()
}

func (p *Pipeline) countRemaining() int {
	n := 0
	for range p.queue { // closed: this drains the leftovers and terminates
		n++
	}
	if n > 0 {
		p.o.Metrics.Dropped.With(DropShutdown).Add(uint64(n))
	}
	return n + int(p.droppedInFlight.Load())
}

func (p *Pipeline) worker(ctx context.Context) {
	defer p.wg.Done()
	batch := make([]transport.Item, 0, p.o.BatchMaxEvents)
	size := 0
	tick := time.NewTicker(p.o.FlushInterval)
	defer tick.Stop()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		p.deliver(ctx, batch)
		clear(batch)
		batch, size = batch[:0], 0
	}
	for {
		select {
		case it, ok := <-p.queue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, it)
			p.inflight.Add(1)
			size += len(it.Raw)
			if len(batch) >= p.o.BatchMaxEvents || size >= p.o.BatchMaxBytes {
				flush()
			}
		case <-tick.C:
			flush()
		case <-ctx.Done():
			// hard stop: whatever this worker holds is accounted, then it exits
			p.abandon(len(batch))
			return
		}
	}
}

// abandon accounts events a worker held when a hard stop interrupted delivery.
func (p *Pipeline) abandon(n int) {
	if n == 0 {
		return
	}
	p.droppedInFlight.Add(int64(n))
	p.inflight.Add(int64(-n))
	p.o.Metrics.Dropped.With(DropShutdown).Add(uint64(n))
}

// deliver sends one batch with bounded retries. It always accounts for every event.
func (p *Pipeline) deliver(ctx context.Context, items []transport.Item) {
	n := len(items)
	m := p.o.Metrics
	batch := transport.Batch{ID: p.o.NewID(), Items: items}
	for attempt := 1; ; attempt++ {
		start := time.Now()
		err := p.o.Sink.Send(ctx, batch)
		m.SendLatency.Observe(time.Since(start))
		if err == nil {
			m.Sent.Add(uint64(n))
			m.BatchesSent.Inc()
			p.inflight.Add(int64(-n))
			return
		}
		var terr *transport.Error
		retryable := true
		var wait time.Duration
		if errors.As(err, &terr) {
			m.TransportErrors.With(terr.Kind).Inc()
			retryable, wait = terr.Retryable, terr.RetryAfter
		} else {
			m.TransportErrors.With(transport.KindOther).Inc()
		}
		if ctx.Err() != nil {
			p.abandon(n)
			return
		}
		if !retryable || attempt >= p.o.MaxAttempts {
			m.Failed.Add(uint64(n))
			p.inflight.Add(int64(-n))
			p.o.Log.Error("batch abandoned", "stream", "ops", "sink", p.o.Sink.Name(), "events", n,
				"attempts", attempt, "retryable", retryable, "error", err.Error())
			return
		}
		m.Retries.Inc()
		if wait <= 0 || wait > p.o.BackoffMax {
			wait = p.backoff(attempt)
		}
		p.o.Log.Warn("batch delivery failed, retrying", "stream", "ops", "sink", p.o.Sink.Name(),
			"events", n, "attempt", attempt, "retry_in", wait.String(), "error", err.Error())
		if !sleep(ctx, wait) {
			p.abandon(n)
			return
		}
	}
}

// backoff is exponential with full jitter: uniform in [base, min(max, base*2^(attempt-1))].
func (p *Pipeline) backoff(attempt int) time.Duration {
	ceil := p.o.BackoffBase
	for i := 1; i < attempt && ceil < p.o.BackoffMax; i++ {
		ceil *= 2
	}
	if ceil > p.o.BackoffMax {
		ceil = p.o.BackoffMax
	}
	return p.o.BackoffBase + p.o.Jitter(ceil-p.o.BackoffBase+1)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
