package transport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/config"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
)

func sampleEvent(id string) *contract.Event {
	return &contract.Event{
		SchemaVersion: contract.SchemaVersion, EventID: id, EventType: contract.EventTypeHTTPTransaction,
		TenantID: "tenant-1", AgentID: "agent-1", ObservedAt: "2026-11-06T14:30:00.000Z",
		Direction: contract.DirectionUnknown, Mode: contract.ModePassive, Source: "gateway",
		Request:  contract.Request{Method: "GET", Host: "api.local", Route: "/users/{id}", QueryKeys: []string{"page"}},
		Response: &contract.Response{StatusCode: 200},
		Identity: &contract.Identity{PrincipalRef: "0123456789abcdef0123456789abcdef", KeyID: "k1"},
		Security: contract.Security{BOLA: &contract.BOLAIndicator{Violation: true, Rule: "/users/{id}", Param: "id", Claim: "sub"}},
	}
}

func batchOf(ids ...string) Batch {
	b := Batch{ID: contract.NewID()}
	for _, id := range ids {
		ev := sampleEvent(id)
		raw, _ := json.Marshal(ev)
		b.Items = append(b.Items, Item{Event: ev, Raw: raw})
	}
	return b
}

func httpCfg() config.Transport { return config.Transport{RequestTO: 2 * time.Second} }

func newV1(t *testing.T, url string, client *http.Client) *V1Sink {
	t.Helper()
	if client == nil {
		var err error
		if client, err = NewHTTPClient(httpCfg(), 2); err != nil {
			t.Fatal(err)
		}
	}
	return &V1Sink{HTTP: client, BaseURL: url, TenantID: "tenant-1", AgentID: "agent-1", UserAgent: "test/1",
		Credential: func() string { return "agent-secret" }, Now: func() time.Time { return time.Unix(1_700_000_000, 0) }}
}

const id1, id2 = "123e4567-e89b-42d3-a456-426614174001", "123e4567-e89b-42d3-a456-426614174002"

func TestV1RequestShapeAndAuthentication(t *testing.T) {
	var got *http.Request
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, body = r, nil
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	b := batchOf(id1, id2)
	if err := newV1(t, srv.URL, nil).Send(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	h := got.Header
	if got.Method != "POST" || got.URL.Path != "/v1/events" || h.Get("Authorization") != "Bearer agent-secret" ||
		h.Get("X-ShadowAPI-Tenant") != "tenant-1" || h.Get("X-ShadowAPI-Agent") != "agent-1" ||
		h.Get("X-ShadowAPI-Schema") != "1.0" || h.Get("Idempotency-Key") != b.ID || h.Get("X-ShadowAPI-Timestamp") != "1700000000" ||
		h.Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v", h)
	}
	var wire contract.Batch
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatal(err)
	}
	if err := wire.Validate(); err != nil {
		t.Fatalf("the body the SaaS receives must satisfy the contract: %v", err)
	}
	if wire.BatchID != b.ID || len(wire.Events) != 2 || wire.Events[1].EventID != id2 {
		t.Fatalf("batch = %+v", wire)
	}
	if strings.Contains(string(body), "agent-secret") {
		t.Fatal("credential must not be in the body")
	}
}

func TestV1IdempotencyKeyStableAcrossRetries(t *testing.T) {
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		w.WriteHeader(500)
	}))
	defer srv.Close()
	s, b := newV1(t, srv.URL, nil), batchOf(id1)
	_ = s.Send(context.Background(), b)
	_ = s.Send(context.Background(), b)
	if len(keys) != 2 || keys[0] != keys[1] || keys[0] != b.ID {
		t.Fatalf("keys = %v", keys)
	}
}

func TestStatusClassification(t *testing.T) {
	cases := []struct {
		status    int
		retryable bool
		kind      string
	}{
		{500, true, KindStatus}, {503, true, KindStatus}, {429, true, KindStatus}, {408, true, KindStatus},
		{400, false, KindStatus}, {404, false, KindStatus}, {413, false, KindStatus}, {422, false, KindStatus},
		{401, false, KindAuth}, {403, false, KindAuth}, {302, false, KindStatus},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://127.0.0.1:1/elsewhere")
			w.WriteHeader(c.status)
		}))
		err := newV1(t, srv.URL, nil).Send(context.Background(), batchOf(id1))
		srv.Close()
		var te *Error
		if !errors.As(err, &te) || te.Retryable != c.retryable || te.Kind != c.kind || te.Status != c.status {
			t.Errorf("status %d -> %+v", c.status, err)
		}
	}
}

func TestRetryAfterIsHonoured(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(429)
	}))
	defer srv.Close()
	var te *Error
	if err := newV1(t, srv.URL, nil).Send(context.Background(), batchOf(id1)); !errors.As(err, &te) || te.RetryAfter != 7*time.Second {
		t.Fatalf("%+v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	if err := newV1(t, srv.URL, nil).Send(context.Background(), batchOf(id1)); err == nil || hit {
		t.Fatalf("credentials must not follow redirects (err=%v hit=%v)", err, hit)
	}
}

func TestTimeoutAndConnectionErrors(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(release)
	c, _ := NewHTTPClient(config.Transport{RequestTO: 100 * time.Millisecond}, 1)
	var te *Error
	if err := newV1(t, slow.URL, c).Send(context.Background(), batchOf(id1)); !errors.As(err, &te) || te.Kind != KindTimeout || !te.Retryable {
		t.Fatalf("timeout -> %+v", err)
	}
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	if err := newV1(t, url, nil).Send(context.Background(), batchOf(id1)); !errors.As(err, &te) || te.Kind != KindConnect || !te.Retryable {
		t.Fatalf("connection refused -> %+v", err)
	}
}

func TestContextCancellationIsNotRetryable(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	var te *Error
	if err := newV1(t, srv.URL, nil).Send(ctx, batchOf(id1)); !errors.As(err, &te) || te.Retryable {
		t.Fatalf("%+v", err)
	}
}

func TestTLSCertificatesAreVerified(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(202) }))
	defer srv.Close()
	// default trust store: the test server's certificate is unknown, so delivery must fail
	var te *Error
	err := newV1(t, srv.URL, nil).Send(context.Background(), batchOf(id1))
	if !errors.As(err, &te) || te.Kind != KindTLS {
		t.Fatalf("an untrusted certificate must be rejected, got %+v", err)
	}
	// with the server's certificate configured as the private CA it works
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	pemBytes := pemOf(srv)
	if err := os.WriteFile(ca, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewHTTPClient(config.Transport{RequestTO: 2 * time.Second, CAFile: ca}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := newV1(t, srv.URL, c).Send(context.Background(), batchOf(id1)); err != nil {
		t.Fatalf("private CA should be trusted: %v", err)
	}
}

func TestClientConfigErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(bad, []byte("not a cert"), 0o600)
	if _, err := NewHTTPClient(config.Transport{CAFile: bad}, 1); err == nil {
		t.Fatal("invalid CA bundle must fail")
	}
	if _, err := NewHTTPClient(config.Transport{CAFile: filepath.Join(dir, "none")}, 1); err == nil {
		t.Fatal("missing CA must fail")
	}
	if _, err := NewHTTPClient(config.Transport{ClientCert: bad, ClientKey: bad}, 1); err == nil {
		t.Fatal("invalid client certificate must fail")
	}
}

func TestLegacyFormatIsPrivacyFiltered(t *testing.T) {
	var body []byte
	var key, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, auth = r.Header.Get("X-API-Key"), r.Header.Get("Authorization")
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(202)
	}))
	defer srv.Close()
	c, _ := NewHTTPClient(httpCfg(), 1)
	s := &LegacySink{HTTP: c, BaseURL: srv.URL, UserAgent: "t", Credential: func() string { return "cp-key" }}
	if err := s.Send(context.Background(), batchOf(id1)); err != nil {
		t.Fatal(err)
	}
	if key != "cp-key" || auth != "" {
		t.Fatalf("key=%q auth=%q", key, auth)
	}
	var evs []LegacyEvent
	if err := json.Unmarshal(body, &evs); err != nil || len(evs) != 1 {
		t.Fatalf("%v %s", err, body)
	}
	e := evs[0]
	if e.Path != "/users/{id}" || e.Status != 200 || e.Subject != "0123456789abcdef0123456789abcdef" ||
		!e.Bola.Violation || e.Source != "gateway" || e.Ts == 0 {
		t.Fatalf("legacy event = %+v", e)
	}
	if !strings.Contains(e.Bola.Reason, `"sub"`) || strings.ContainsAny(e.Bola.Reason, "0123456789") {
		t.Fatalf("reason must name the rule but carry no values: %q", e.Bola.Reason)
	}
}

func TestErrorMessageNeverContainsCredential(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	err := newV1(t, url, nil).Send(context.Background(), batchOf(id1))
	if err == nil || strings.Contains(err.Error(), "agent-secret") {
		t.Fatalf("error leaks credential: %v", err)
	}
}
