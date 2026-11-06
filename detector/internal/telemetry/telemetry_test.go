package telemetry

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestExpositionFormatAndValues(t *testing.T) {
	m := New()
	m.Observed.Add(3)
	m.Dropped.With("queue_full").Add(2)
	m.Dropped.With("shutdown").Inc()
	m.SendLatency.Observe(30 * time.Millisecond)
	m.SendLatency.Observe(20 * time.Second)
	m.BindQueue(func() int { return 7 }, 100)
	var b strings.Builder
	if _, err := m.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"# TYPE shadowapi_agent_events_observed_total counter", "shadowapi_agent_events_observed_total 3",
		`shadowapi_agent_events_dropped_total{reason="queue_full"} 2`, `shadowapi_agent_events_dropped_total{reason="shutdown"} 1`,
		`shadowapi_agent_send_duration_seconds_bucket{le="0.05"} 1`, `shadowapi_agent_send_duration_seconds_bucket{le="+Inf"} 2`,
		"shadowapi_agent_send_duration_seconds_count 2", "shadowapi_agent_buffer_events 7", "shadowapi_agent_buffer_capacity_events 100",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	var again strings.Builder
	_, _ = m.WriteTo(&again)
	if strings.Index(out, "dropped_total{") != strings.Index(again.String(), "dropped_total{") {
		t.Error("label order must be deterministic")
	}
	if m.Dropped.Total() != 3 {
		t.Fatalf("total = %d", m.Dropped.Total())
	}
}

func TestConcurrentUpdates(t *testing.T) {
	m := New()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				m.Sent.Inc()
				m.TransportErrors.With("connect").Inc()
				m.SendLatency.Observe(time.Millisecond)
				var b strings.Builder
				_, _ = m.WriteTo(&b)
			}
		}()
	}
	wg.Wait()
	if m.Sent.Value() != 8000 || m.TransportErrors.With("connect").Value() != 8000 || m.SendLatency.Count() != 8000 {
		t.Fatal("lost updates")
	}
}
