// Package telemetry holds the agent's operational metrics and renders them in the
// Prometheus text exposition format. It has no third-party dependencies and all
// types are safe for concurrent use.
package telemetry

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Counter is a monotonically increasing value.
type Counter struct{ v atomic.Uint64 }

func (c *Counter) Inc()          { c.v.Add(1) }
func (c *Counter) Add(n uint64)  { c.v.Add(n) }
func (c *Counter) Value() uint64 { return c.v.Load() }

// CounterVec is a counter family with a single label. Callers must use a small,
// fixed set of label values (reasons, kinds): the series count is bounded by design.
type CounterVec struct {
	label string
	mu    sync.RWMutex
	m     map[string]*Counter
}

func NewCounterVec(label string) *CounterVec {
	return &CounterVec{label: label, m: map[string]*Counter{}}
}

func (c *CounterVec) With(value string) *Counter {
	c.mu.RLock()
	ctr := c.m[value]
	c.mu.RUnlock()
	if ctr != nil {
		return ctr
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctr = c.m[value]; ctr == nil {
		ctr = &Counter{}
		c.m[value] = ctr
	}
	return ctr
}

// Total sums all label values.
func (c *CounterVec) Total() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var t uint64
	for _, v := range c.m {
		t += v.Value()
	}
	return t
}

// Histogram is a fixed-bucket latency histogram (seconds).
type Histogram struct {
	bounds  []float64
	buckets []atomic.Uint64 // len(bounds)+1, last is +Inf
	count   atomic.Uint64
	sumNs   atomic.Uint64
}

func NewHistogram(bounds ...float64) *Histogram {
	return &Histogram{bounds: bounds, buckets: make([]atomic.Uint64, len(bounds)+1)}
}

func (h *Histogram) Observe(d time.Duration) {
	sec := d.Seconds()
	i := sort.SearchFloat64s(h.bounds, sec)
	h.buckets[i].Add(1)
	h.count.Add(1)
	h.sumNs.Add(uint64(d.Nanoseconds()))
}

func (h *Histogram) Count() uint64 { return h.count.Load() }

// Metrics is the complete metric set of the agent.
type Metrics struct {
	start time.Time

	Observed        Counter     // events received from capture sources
	Normalized      Counter     // events successfully converted to the contract
	Rejected        *CounterVec // reason: malformed events refused before queueing
	Sent            Counter     // events acknowledged by the destination
	Failed          Counter     // events given up on after a permanent error / exhausted retries
	Dropped         *CounterVec // reason: events lost to saturation or shutdown (never silent)
	Retries         Counter
	BatchesSent     Counter
	TransportErrors *CounterVec // kind: connect|timeout|status|auth|other
	SendLatency     *Histogram
	SecurityEvents  *CounterVec // kind: bola_violation
	Spooled         Counter     // events written to the disk spool instead of being dropped
	Replayed        Counter     // spooled events later acknowledged by the destination (also counted in Sent)
	SpoolLost       *CounterVec // reason: full|expired|corrupt|too_big|rejected
	PolicyDecisions *CounterVec // action: allow|monitor|block|rate_limit|mask
	PolicyRejected  *CounterVec // reason: invalid|scope
	PolicySync      *CounterVec // result: ok|error

	policyCount func() int
	spoolStats  func() (int, int64)
	queueDepth  func() int
	queueCap    int
}

func New() *Metrics {
	return &Metrics{
		start:           time.Now(),
		Rejected:        NewCounterVec("reason"),
		Dropped:         NewCounterVec("reason"),
		TransportErrors: NewCounterVec("kind"),
		SecurityEvents:  NewCounterVec("kind"),
		SpoolLost:       NewCounterVec("reason"),
		PolicyDecisions: NewCounterVec("action"),
		PolicyRejected:  NewCounterVec("reason"),
		PolicySync:      NewCounterVec("result"),
		SendLatency:     NewHistogram(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
	}
}

// BindPolicies lets the exporter report how many policies are live.
func (m *Metrics) BindPolicies(count func() int) { m.policyCount = count }

// BindSpool lets the exporter report the spool size.
func (m *Metrics) BindSpool(stats func() (int, int64)) { m.spoolStats = stats }

// BindQueue lets the exporter report the live buffer depth.
func (m *Metrics) BindQueue(depth func() int, capacity int) {
	m.queueDepth, m.queueCap = depth, capacity
}

func (m *Metrics) Uptime() time.Duration { return time.Since(m.start) }

// WriteTo renders every metric. Output order is deterministic.
func (m *Metrics) WriteTo(w io.Writer) (int64, error) {
	var b strings.Builder
	counter := func(name, help string, v uint64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, v)
	}
	vec := func(name, help string, c *CounterVec) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s counter\n", name, help, name)
		c.mu.RLock()
		keys := make([]string, 0, len(c.m))
		for k := range c.m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s{%s=%q} %d\n", name, c.label, k, c.m[k].Value())
		}
		c.mu.RUnlock()
	}
	gauge := func(name, help string, v float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %s\n", name, help, name, name, fmtFloat(v))
	}
	counter("shadowapi_agent_events_observed_total", "Events received from capture sources.", m.Observed.Value())
	counter("shadowapi_agent_events_normalized_total", "Events converted to the versioned contract.", m.Normalized.Value())
	vec("shadowapi_agent_events_rejected_total", "Events refused before queueing, by reason.", m.Rejected)
	counter("shadowapi_agent_events_sent_total", "Events acknowledged by the destination.", m.Sent.Value())
	counter("shadowapi_agent_events_failed_total", "Events abandoned after a permanent error or exhausted retries.", m.Failed.Value())
	vec("shadowapi_agent_events_dropped_total", "Events lost to buffer saturation or shutdown, by reason.", m.Dropped)
	counter("shadowapi_agent_send_retries_total", "Batch delivery retries.", m.Retries.Value())
	counter("shadowapi_agent_batches_sent_total", "Batches acknowledged by the destination.", m.BatchesSent.Value())
	vec("shadowapi_agent_transport_errors_total", "Delivery attempts that failed, by kind.", m.TransportErrors)
	vec("shadowapi_agent_security_events_total", "Local security detections, by kind.", m.SecurityEvents)
	counter("shadowapi_agent_events_spooled_total", "Events written to the disk spool.", m.Spooled.Value())
	counter("shadowapi_agent_events_replayed_total", "Spooled events later delivered.", m.Replayed.Value())
	vec("shadowapi_agent_spool_lost_total", "Spooled events lost, by reason.", m.SpoolLost)
	vec("shadowapi_agent_policy_decisions_total", "Answers given by /decide, by action.", m.PolicyDecisions)
	vec("shadowapi_agent_policy_rejected_total", "Policies or envelopes refused, by reason.", m.PolicyRejected)
	vec("shadowapi_agent_policy_sync_total", "Policy synchronisation attempts, by result.", m.PolicySync)

	h := m.SendLatency
	b.WriteString("# HELP shadowapi_agent_send_duration_seconds Duration of delivery attempts.\n# TYPE shadowapi_agent_send_duration_seconds histogram\n")
	var cum uint64
	for i, bound := range h.bounds {
		cum += h.buckets[i].Load()
		fmt.Fprintf(&b, "shadowapi_agent_send_duration_seconds_bucket{le=%q} %d\n", fmtFloat(bound), cum)
	}
	cum += h.buckets[len(h.bounds)].Load()
	fmt.Fprintf(&b, "shadowapi_agent_send_duration_seconds_bucket{le=\"+Inf\"} %d\n", cum)
	fmt.Fprintf(&b, "shadowapi_agent_send_duration_seconds_sum %s\nshadowapi_agent_send_duration_seconds_count %d\n",
		fmtFloat(float64(h.sumNs.Load())/1e9), h.count.Load())

	if m.queueDepth != nil {
		gauge("shadowapi_agent_buffer_events", "Events currently buffered.", float64(m.queueDepth()))
		gauge("shadowapi_agent_buffer_capacity_events", "Buffer capacity.", float64(m.queueCap))
	}
	if m.spoolStats != nil {
		files, bytes := m.spoolStats()
		gauge("shadowapi_agent_spool_batches", "Batches waiting in the spool.", float64(files))
		gauge("shadowapi_agent_spool_bytes", "Bytes used by the spool.", float64(bytes))
	}
	if m.policyCount != nil {
		gauge("shadowapi_agent_policies_active", "Verified, unexpired policies held by the agent.", float64(m.policyCount()))
	}
	gauge("shadowapi_agent_uptime_seconds", "Seconds since the agent started.", m.Uptime().Seconds())
	n, err := io.WriteString(w, b.String())
	return int64(n), err
}

func fmtFloat(v float64) string {
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	return fmt.Sprintf("%g", v)
}
