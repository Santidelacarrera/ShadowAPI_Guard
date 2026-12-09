// Package pipeline moves events from capture to a transport.Sink without ever blocking
// the capture path and without unbounded memory:
//
//   - Submit never blocks: when the buffer is full the event is dropped AND counted.
//   - A fixed pool of workers batches events and delivers them with bounded retries,
//     exponential backoff and full jitter.
//   - Shutdown stops intake, drains what it can until a deadline, and accounts for
//     whatever is left. Nothing is lost silently.
//
// With a spool configured (internal/spool) events that cannot be delivered after the retry
// budget, or that are still buffered when the shutdown deadline passes, are written to disk
// instead of being dropped, and a replay loop sends them when the destination recovers (also
// after a restart). Without one, events buffered in memory are lost if the process is killed.
// Accounting invariant: submitted = (sent - replayed) + failed + dropped + spooled.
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
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/spool"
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

	// Spool is optional durable storage for undeliverable events; ReplayInterval paces its replay.
	Spool          *spool.Spool
	ReplayInterval time.Duration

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
	droppedInFlight atomic.Int64 // events abandoned while a worker held them (hard stop) and not spooled
	replayStop      chan struct{}
	stopOnce        sync.Once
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
	if o.ReplayInterval <= 0 {
		o.ReplayInterval = 15 * time.Second
	}
	p := &Pipeline{o: o, queue: make(chan transport.Item, o.QueueSize), replayStop: make(chan struct{})}
	o.Metrics.BindQueue(p.Depth, o.QueueSize)
	if o.Spool != nil {
		o.Metrics.BindSpool(o.Spool.Stats)
	}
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
	if p.o.Spool != nil {
		p.wg.Add(1)
		go p.replayLoop(ctx)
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
	p.stopOnce.Do(func() { close(p.replayStop) })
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
	var left []transport.Item
	for it := range p.queue { // closed: this drains the leftovers and terminates
		left = append(left, it)
	}
	n := len(left)
	if n > 0 && !p.spill(left) {
		p.o.Metrics.Dropped.With(DropShutdown).Add(uint64(n))
	}
	return n + int(p.droppedInFlight.Load())
}

// spill writes events to the spool. It reports true when every event is safely on disk; otherwise the
// caller accounts for them (dropped or failed). Evictions made to fit the budget are counted as losses.
func (p *Pipeline) spill(items []transport.Item) bool {
	if p.o.Spool == nil || len(items) == 0 {
		return false
	}
	stored, losses, err := p.o.Spool.Put(items)
	p.countSpoolLosses(losses)
	if err != nil {
		p.o.Log.Error("spool write failed", "stream", "ops", "events", len(items), "error", err.Error())
		return false
	}
	p.o.Metrics.Spooled.Add(uint64(stored))
	return true
}

func (p *Pipeline) countSpoolLosses(losses []spool.Loss) {
	for _, l := range losses {
		if l.Events > 0 {
			p.o.Metrics.SpoolLost.With(l.Reason).Add(uint64(l.Events))
			p.o.Log.Warn("spooled events lost", "stream", "ops", "reason", l.Reason, "events", l.Events)
		}
	}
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
			// hard stop: whatever this worker holds is spooled or accounted, then it exits
			p.abandon(batch)
			return
		}
	}
}

// abandon accounts events a worker held when a hard stop interrupted delivery.
func (p *Pipeline) abandon(items []transport.Item) {
	n := len(items)
	if n == 0 {
		return
	}
	p.inflight.Add(int64(-n))
	if p.spill(items) {
		return // safe on disk: not lost
	}
	p.droppedInFlight.Add(int64(n))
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
			p.abandon(items)
			return
		}
		if retryable && attempt >= p.o.MaxAttempts && p.spill(items) {
			p.inflight.Add(int64(-n)) // the destination is unreachable: keep the events on disk for replay
			p.o.Log.Warn("batch spooled", "stream", "ops", "sink", p.o.Sink.Name(), "events", n, "attempts", attempt)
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
			p.abandon(items)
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

// replayLoop sends spooled batches when the live traffic leaves room, oldest first. A batch stays on
// disk until the destination acknowledges it; a batch the destination permanently refuses is dropped.
func (p *Pipeline) replayLoop(ctx context.Context) {
	defer p.wg.Done()
	t := time.NewTicker(p.o.ReplayInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.replayStop:
			return
		case <-t.C:
			p.replayOnce(ctx)
		}
	}
}

func (p *Pipeline) replayOnce(ctx context.Context) {
	m := p.o.Metrics
	for i := 0; i < 20 && ctx.Err() == nil; i++ {
		if len(p.queue) > cap(p.queue)/2 {
			return // live traffic first
		}
		id, items, losses, ok := p.o.Spool.Next()
		p.countSpoolLosses(losses)
		if !ok {
			return
		}
		start := time.Now()
		err := p.o.Sink.Send(ctx, transport.Batch{ID: p.o.NewID(), Items: items})
		m.SendLatency.Observe(time.Since(start))
		if err == nil {
			_ = p.o.Spool.Ack(id)
			m.Sent.Add(uint64(len(items)))
			m.Replayed.Add(uint64(len(items)))
			m.BatchesSent.Inc()
			continue
		}
		var terr *transport.Error
		if errors.As(err, &terr) {
			m.TransportErrors.With(terr.Kind).Inc()
			if !terr.Retryable && terr.Kind != transport.KindAuth { // refused for good (e.g. 400): replaying cannot help
				_ = p.o.Spool.Ack(id)
				m.SpoolLost.With("rejected").Add(uint64(len(items)))
				p.o.Log.Error("spooled batch refused by the destination", "stream", "ops", "events", len(items), "error", err.Error())
				continue
			}
		} else {
			m.TransportErrors.With(transport.KindOther).Inc()
		}
		return // still unreachable (or credential problem): try again next tick
	}
}
