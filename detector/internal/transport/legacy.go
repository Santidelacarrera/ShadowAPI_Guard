package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
)

// LegacySink adapts contract events to the control plane's current POST /events format
// (control-plane/app/ingest.py: Event). It exists for backwards compatibility until the
// SaaS ingests the versioned contract (phase 2); it receives only the privacy-filtered
// view: templated route instead of the raw path, a keyed pseudonym instead of the JWT
// subject, and a value-free BOLA reason.
type LegacySink struct {
	HTTP       *http.Client
	BaseURL    string
	UserAgent  string
	Credential func() string
}

type LegacyEvent struct {
	Ts       float64    `json:"ts,omitempty"`
	Method   string     `json:"method"`
	Path     string     `json:"path"`
	Host     string     `json:"host,omitempty"`
	Status   int        `json:"status"`
	ReqBody  string     `json:"req_body,omitempty"`
	RespBody string     `json:"resp_body,omitempty"`
	Subject  string     `json:"subject,omitempty"`
	Bola     LegacyBola `json:"bola"`
	Source   string     `json:"source,omitempty"`
}

type LegacyBola struct {
	Violation bool   `json:"violation"`
	Reason    string `json:"reason"`
}

func (s *LegacySink) Name() string { return "legacy" }

// ToLegacy converts one event; exported for tests and for tooling that replays events.
func ToLegacy(e *contract.Event) LegacyEvent {
	out := LegacyEvent{Method: e.Request.Method, Path: e.Request.Route, Host: e.Request.Host,
		ReqBody: e.Request.BodySample, Source: e.Source}
	if t, err := time.Parse(time.RFC3339Nano, e.ObservedAt); err == nil {
		out.Ts = float64(t.UnixNano()) / 1e9
	}
	if e.Response != nil {
		out.Status, out.RespBody = e.Response.StatusCode, e.Response.BodySample
	}
	if e.Identity != nil {
		out.Subject = e.Identity.PrincipalRef
	}
	if b := e.Security.BOLA; b != nil && b.Violation {
		kind := "configured"
		if b.Learned {
			kind = "learned"
		}
		out.Bola = LegacyBola{Violation: true,
			Reason: fmt.Sprintf("claim %q does not match path parameter %q (%s rule for %s)", b.Claim, b.Param, kind, b.Rule)}
	}
	return out
}

func (s *LegacySink) Send(ctx context.Context, b Batch) error {
	events := make([]LegacyEvent, len(b.Items))
	for i, it := range b.Items {
		events[i] = ToLegacy(it.Event)
	}
	body, err := json.Marshal(events)
	if err != nil {
		return &Error{Kind: KindOther, Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.BaseURL+"/events", bytes.NewReader(body))
	if err != nil {
		return &Error{Kind: KindOther, Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", s.UserAgent)
	if k := s.Credential(); k != "" {
		req.Header.Set("X-API-Key", k)
	}
	return do(s.HTTP, req)
}
