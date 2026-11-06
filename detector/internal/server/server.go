// Package server is the agent's intake: it receives raw L7 observations from probes and
// gateways, runs the local BOLA heuristic, hands the observation to the normaliser (the
// privacy boundary) and submits the resulting contract event to the delivery pipeline.
// It never forwards the Authorization header and never talks to the SaaS directly.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/santidelacarrera/shadowapi_guard/detector/bola"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/config"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/normalize"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/pipeline"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/policy"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/telemetry"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/transport"
)

// DefaultMaxEventBytes bounds a single serialised event (two redacted body samples + metadata).
const DefaultMaxEventBytes = 192 << 10

// Rejection reason for events whose serialised form exceeds maxEventBytes.
const reasonEventTooLarge = "event_too_large"

// InEvent is what probes/gateways send. Fields after Source are optional and only used
// when the capture source knows them (the eBPF probe sends none of them).
type InEvent struct {
	Ts            float64           `json:"ts,omitempty"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Host          string            `json:"host,omitempty"`
	Status        int               `json:"status,omitempty"`
	ReqBody       string            `json:"req_body,omitempty"`
	RespBody      string            `json:"resp_body,omitempty"`
	Authorization string            `json:"authorization,omitempty"`
	Source        string            `json:"source,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	ContentType   string            `json:"content_type,omitempty"`
	RequestID     string            `json:"request_id,omitempty"`
	TraceID       string            `json:"trace_id,omitempty"`
	DurationMS    float64           `json:"duration_ms,omitempty"`
}

// Submitter is the part of the pipeline the intake depends on.
type Submitter interface {
	Submit(transport.Item) error
}

// Server wires intake to detection, normalisation and delivery.
type Server struct {
	Detector   *bola.Detector
	Normalizer *normalize.Normalizer
	Pipeline   Submitter
	Metrics    *telemetry.Metrics
	Log        *slog.Logger
	Token      config.Secret // optional shared secret required from capture sources
	Limits     config.Intake
	// MaxEventBytes bounds one serialised event; DefaultMaxEventBytes when zero.
	MaxEventBytes int
	// Policy and Pseudo enable POST /decide (nil: the endpoint answers 404).
	Policy *policy.Store
	Pseudo *normalize.Pseudonymizer
}

// Result of handling one event.
type Result int

const (
	Accepted Result = iota
	Rejected
	Dropped
)

// Handle processes one observation. It never blocks on the network.
func (s *Server) Handle(in InEvent) Result {
	s.Metrics.Observed.Inc()
	input := normalize.Input{
		Ts: in.Ts, Method: in.Method, Path: in.Path, Host: in.Host, Status: in.Status,
		ReqBody: in.ReqBody, RespBody: in.RespBody, Headers: lowerKeys(in.Headers),
		ContentType: in.ContentType, RequestID: in.RequestID, TraceID: in.TraceID,
		DurationMS: in.DurationMS, Source: in.Source,
	}
	if in.Authorization != "" { // consumed here, never forwarded
		v := s.Detector.Check(in.Path, in.Authorization, in.Status)
		input.Subject = v.Subject
		// a request the application rejected was not a successful object access
		if v.Violation && in.Status < 400 && v.Rule != nil {
			input.BOLA = &normalize.BOLAVerdict{Violation: true, Rule: v.Rule.Template,
				Param: v.Rule.Param, Claim: v.Rule.Claim, Learned: v.Rule.Learned}
		}
	}
	ev, err := s.Normalizer.Normalize(input)
	if err != nil {
		var rej *normalize.RejectError
		reason := normalize.ReasonInvalidEvent
		if errors.As(err, &rej) {
			reason = rej.Reason
		}
		s.Metrics.Rejected.With(reason).Inc()
		return Rejected
	}
	raw, err := json.Marshal(ev)
	limit := s.MaxEventBytes
	if limit <= 0 {
		limit = DefaultMaxEventBytes
	}
	if err != nil || len(raw) > limit {
		s.Metrics.Rejected.With(reasonEventTooLarge).Inc()
		return Rejected
	}
	s.Metrics.Normalized.Inc()
	if ev.Security.BOLA != nil {
		s.Metrics.SecurityEvents.With("bola_violation").Inc()
		// Security stream: pseudonymous references and rule names only, never raw values.
		principal := ""
		if ev.Identity != nil {
			principal = ev.Identity.PrincipalRef
		}
		s.Log.Warn("bola indication", "stream", "security", "event_id", ev.EventID, "route", ev.Request.Route,
			"principal_ref", principal, "rule", ev.Security.BOLA.Rule, "learned", ev.Security.BOLA.Learned)
	}
	if err := s.Pipeline.Submit(transport.Item{Event: ev, Raw: raw}); err != nil {
		return Dropped
	}
	return Accepted
}

func lowerKeys(h map[string]string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[strings.ToLower(k)] = v
	}
	return out
}

func (s *Server) authorized(r *http.Request) bool {
	if !s.Token.Set() {
		return true
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.Token.Value())) == 1
}

// Handler exposes the intake and operational endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = s.Metrics.WriteTo(w)
	})
	mux.HandleFunc("GET /rules", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var learned []bola.Rule
		if s.Detector.Learner != nil {
			learned = s.Detector.Learner.Rules()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"learned": learned})
	})
	mux.HandleFunc("POST /events", s.postEvents)
	mux.HandleFunc("POST /decide", s.decide)
	mux.HandleFunc("GET /policies", func(w http.ResponseWriter, r *http.Request) {
		if s.Policy == nil {
			http.NotFound(w, r)
			return
		}
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"policies": s.Policy.Active()})
	})
	return mux
}

func (s *Server) postEvents(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.Limits.MaxRequestBytes)
	dec := json.NewDecoder(r.Body)
	tok, err := dec.Token()
	if d, ok := tok.(json.Delim); err != nil || !ok || d != '[' {
		http.Error(w, "expected a JSON array of events", http.StatusBadRequest)
		return
	}
	var accepted, dropped, rejected int
	for n := 0; dec.More(); n++ {
		if n >= s.Limits.MaxEvents {
			http.Error(w, "too many events in one request", http.StatusRequestEntityTooLarge)
			return
		}
		var e InEvent
		if err := dec.Decode(&e); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			} else {
				http.Error(w, "invalid event", http.StatusBadRequest)
			}
			return
		}
		switch s.Handle(e) {
		case Accepted:
			accepted++
		case Dropped:
			dropped++
		default:
			rejected++
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if accepted == 0 && dropped > 0 {
		// Saturated or shutting down: tell the capture source to keep its buffer and retry.
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
	} else {
		w.WriteHeader(http.StatusAccepted)
	}
	_ = json.NewEncoder(w).Encode(map[string]int{"accepted": accepted, "dropped": dropped, "rejected": rejected})
}

// decideRequest is what an inline component (gateway, WAF, proxy) sends to ask for a verdict.
// It may send the already-pseudonymous principal_ref, or the raw subject so the agent (which holds
// the tenant key) computes the reference; the raw subject is used in memory only.
type decideRequest struct {
	Method       string `json:"method"`
	Path         string `json:"path"`
	Route        string `json:"route"`
	PrincipalRef string `json:"principal_ref"`
	Subject      string `json:"subject"`
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	if s.Policy == nil {
		http.NotFound(w, r)
		return
	}
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req decideRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	route := req.Route
	if route == "" {
		var ok bool
		if route, ok = normalize.Route(req.Path); !ok {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
	}
	principal := req.PrincipalRef
	if principal == "" && req.Subject != "" && s.Pseudo != nil {
		principal = s.Pseudo.Ref("principal", req.Subject)
	}
	d := s.Policy.Decide(strings.ToUpper(req.Method), route, principal)
	s.Metrics.PolicyDecisions.With(d.Action).Inc()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(d)
}

var _ Submitter = (*pipeline.Pipeline)(nil)
