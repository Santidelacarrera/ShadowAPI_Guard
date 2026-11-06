package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
)

// V1Sink posts contract batches to {BaseURL}/v1/events. The destination authenticates the
// agent with a bearer credential over TLS (optionally mTLS), scopes the batch by the
// tenant/agent headers and body, de-duplicates by Idempotency-Key (the batch id) and
// bounds replay with the timestamp header.
type V1Sink struct {
	HTTP      *http.Client
	BaseURL   string
	TenantID  string
	AgentID   string
	UserAgent string
	// Credential returns the current secret; called on every attempt so rotation applies live.
	Credential func() string
	Now        func() time.Time
}

func (s *V1Sink) Name() string { return "v1" }

func (s *V1Sink) Send(ctx context.Context, b Batch) error {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	raw := make([]json.RawMessage, len(b.Items))
	for i, it := range b.Items {
		raw[i] = it.Raw
	}
	sent := now()
	body, err := json.Marshal(contract.RawBatch{
		SchemaVersion: contract.SchemaVersion, BatchID: b.ID, TenantID: s.TenantID, AgentID: s.AgentID,
		SentAt: contract.FormatTime(sent), Events: raw,
	})
	if err != nil {
		return &Error{Kind: KindOther, Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.BaseURL+"/v1/events", bytes.NewReader(body))
	if err != nil {
		return &Error{Kind: KindOther, Err: err}
	}
	h := req.Header
	h.Set("Content-Type", "application/json")
	h.Set("User-Agent", s.UserAgent)
	h.Set("Authorization", "Bearer "+s.Credential())
	h.Set("X-ShadowAPI-Tenant", s.TenantID)
	h.Set("X-ShadowAPI-Agent", s.AgentID)
	h.Set("X-ShadowAPI-Schema", contract.SchemaVersion)
	h.Set("X-ShadowAPI-Timestamp", strconv.FormatInt(sent.Unix(), 10))
	h.Set("Idempotency-Key", b.ID)
	return do(s.HTTP, req)
}
