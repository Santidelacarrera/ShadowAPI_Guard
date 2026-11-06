package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/telemetry"
)

const maxEnvelopeBytes = 4 << 20

// Syncer polls the SaaS for policies and reports acknowledgements. It never blocks capture:
// a failing SaaS leaves the previously verified policies in place until they expire.
type Syncer struct {
	HTTP       *http.Client
	BaseURL    string
	UserAgent  string
	Credential func() string
	Store      *Store
	Interval   time.Duration
	Metrics    *telemetry.Metrics
	Log        *slog.Logger

	acked map[string]string // policy@version -> state already reported
}

// Run polls until ctx is cancelled.
func (y *Syncer) Run(ctx context.Context) {
	y.acked = map[string]string{}
	for {
		if err := y.SyncOnce(ctx); err != nil && ctx.Err() == nil {
			y.Metrics.PolicySync.With("error").Inc()
			y.Log.Warn("policy sync failed", "stream", "ops", "error", err.Error())
		}
		wait := y.Interval + time.Duration(rand.Int64N(int64(y.Interval/5)+1)) // jitter spreads a fleet's polls
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// SyncOnce fetches, applies and acknowledges once.
func (y *Syncer) SyncOnce(ctx context.Context) error {
	if y.acked == nil {
		y.acked = map[string]string{}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, y.BaseURL+"/v1/agent/policies", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+y.Credential())
	req.Header.Set("User-Agent", y.UserAgent)
	resp, err := y.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return fmt.Errorf("policy endpoint answered http %d", resp.StatusCode)
	}
	var env Envelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxEnvelopeBytes)).Decode(&env); err != nil {
		return errors.New("malformed policy envelope")
	}
	acks, err := y.Store.Apply(env)
	if err != nil {
		y.Metrics.PolicyRejected.With("scope").Inc()
		return err
	}
	y.Metrics.PolicySync.With("ok").Inc()
	for _, a := range acks {
		if a.State == "rejected" {
			y.Metrics.PolicyRejected.With("invalid").Inc()
			y.Log.Warn("policy rejected", "stream", "security", "policy_id", a.PolicyID, "version", a.Version, "reason", a.Detail)
		}
		key := fmt.Sprintf("%s@%d", a.PolicyID, a.Version)
		if y.acked[key] == a.State+fmt.Sprint(a.Enforced) {
			continue
		}
		if err := y.sendAck(ctx, a); err != nil {
			return err
		}
		y.acked[key] = a.State + fmt.Sprint(a.Enforced)
	}
	return nil
}

func (y *Syncer) sendAck(ctx context.Context, a Ack) error {
	body, _ := json.Marshal(a)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, y.BaseURL+"/v1/agent/policies/ack", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+y.Credential())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", y.UserAgent)
	resp, err := y.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("ack answered http %d", resp.StatusCode)
	}
	return nil
}
