package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/bola"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/config"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/normalize"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/pipeline"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/policy"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/telemetry"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/transport"
)

func tok(payload string) string {
	e := base64.RawURLEncoding.EncodeToString
	return "Bearer " + e([]byte(`{}`)) + "." + e([]byte(payload)) + ".s"
}

type stubSubmitter struct {
	mu    sync.Mutex
	items []transport.Item
	err   error
}

func (s *stubSubmitter) Submit(it transport.Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.items = append(s.items, it)
	return nil
}

func limits() config.Intake {
	return config.Intake{MaxRequestBytes: 64 << 10, MaxEvents: 50, MaxPathBytes: 4096}
}

func build(t *testing.T, sub Submitter, logs io.Writer) (*Server, *telemetry.Metrics) {
	t.Helper()
	p, _ := normalize.NewPseudonymizer(bytes.Repeat([]byte("k"), 32), "tenant-1", "k1")
	n, err := normalize.New(normalize.Options{TenantID: "tenant-1", AgentID: "agent-1", ObjectRefs: true, Pseudo: p,
		HeaderAllowlist: []string{"content-type"}})
	if err != nil {
		t.Fatal(err)
	}
	m := telemetry.New()
	det := bola.New([]bola.Rule{{Template: "/users/{id}", Param: "id", Claim: "sub"}})
	return &Server{Detector: det, Normalizer: n, Pipeline: sub, Metrics: m, Limits: limits(),
		Log: slog.New(slog.NewJSONHandler(logs, nil))}, m
}

func post(s *Server, body string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/events", strings.NewReader(body))
	for i := 0; i < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestAuthorizationIsConsumedAndBOLADetectedWithoutValues(t *testing.T) {
	sub, logs := &stubSubmitter{}, &bytes.Buffer{}
	s, m := build(t, sub, logs)
	body := `[{"method":"GET","path":"/users/2?access_token=ZZZ","status":200,"authorization":"` + tok(`{"sub":"alice@example.com"}`) + `"}]`
	if rec := post(s, body); rec.Code != 202 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if len(sub.items) != 1 {
		t.Fatal("event not submitted")
	}
	ev := sub.items[0].Event
	if ev.Security.BOLA == nil || !ev.Security.BOLA.Violation || ev.Security.BOLA.Rule != "/users/{id}" {
		t.Fatalf("violation not reported: %+v", ev.Security)
	}
	if !ev.Security.CredentialsInQuery {
		t.Fatal("credential in query must be flagged")
	}
	all := string(sub.items[0].Raw) + logs.String()
	for _, leak := range []string{"Bearer", "alice", "ZZZ", "authorization", "eyJ"} {
		if strings.Contains(all, leak) {
			t.Fatalf("%q leaked into event or logs:\n%s", leak, all)
		}
	}
	if m.SecurityEvents.With("bola_violation").Value() != 1 || !strings.Contains(logs.String(), `"stream":"security"`) {
		t.Fatal("security event must be counted and logged on the security stream")
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("event violates the contract: %v", err)
	}
}

func TestDeniedRequestIsNotBOLA(t *testing.T) {
	sub := &stubSubmitter{}
	s, _ := build(t, sub, io.Discard)
	post(s, `[{"method":"GET","path":"/users/2","status":403,"authorization":"`+tok(`{"sub":"1"}`)+`"}]`)
	if sub.items[0].Event.Security.BOLA != nil {
		t.Fatal("a request the application rejected was not a successful object access")
	}
	post(s, `[{"method":"GET","path":"/users/1","status":200,"authorization":"`+tok(`{"sub":"1"}`)+`"}]`)
	if sub.items[1].Event.Security.BOLA != nil || sub.items[1].Event.Identity == nil {
		t.Fatal("owner access: no indication, but identity must be pseudonymised")
	}
}

func TestIntakeValidation(t *testing.T) {
	s, m := build(t, &stubSubmitter{}, io.Discard)
	if rec := post(s, `{"not":"array"}`); rec.Code != 400 {
		t.Fatalf("object body -> %d", rec.Code)
	}
	if rec := post(s, `nonsense`); rec.Code != 400 {
		t.Fatalf("garbage -> %d", rec.Code)
	}
	if rec := post(s, `[{"method":"GET","path":"/a"}, 5]`); rec.Code != 400 {
		t.Fatalf("bad element -> %d", rec.Code)
	}
	many := "[" + strings.Repeat(`{"method":"GET","path":"/a"},`, 60) + `{"method":"GET","path":"/a"}]`
	if rec := post(s, many); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too many events -> %d", rec.Code)
	}
	huge := `[{"method":"GET","path":"/a","req_body":"` + strings.Repeat("a", 70<<10) + `"}]`
	if rec := post(s, huge); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body -> %d", rec.Code)
	}
	rec := post(s, `[{"method":"GET","path":"/ok"},{"method":"NOPE!","path":"/a"},{"method":"GET","path":"no-slash"}]`)
	var res map[string]int
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != 202 || res["accepted"] != 1 || res["rejected"] != 2 {
		t.Fatalf("%d %v", rec.Code, res)
	}
	if m.Rejected.With(normalize.ReasonInvalidMethod).Value() != 1 || m.Rejected.With(normalize.ReasonInvalidPath).Value() != 1 {
		t.Fatal("rejections not counted by reason")
	}
	if m.Observed.Value() < 3 {
		t.Fatalf("observed=%d", m.Observed.Value())
	}
}

func TestEventTooLargeIsRejected(t *testing.T) {
	sub := &stubSubmitter{}
	s, m := build(t, sub, io.Discard)
	s.Limits.MaxRequestBytes = 4 << 20
	s.Normalizer, _ = normalize.New(normalize.Options{TenantID: "t", AgentID: "a", CaptureBodies: true, MaxBodyBytes: contract.MaxBodySampleLen})
	s.MaxEventBytes = 4096
	big := strings.Repeat("a ", 4<<10)
	rec := post(s, `[{"method":"POST","path":"/a","status":200,"req_body":"`+big+`","resp_body":"`+big+`"}]`)
	if rec.Code != 202 || len(sub.items) != 0 || m.Rejected.With(reasonEventTooLarge).Value() != 1 {
		t.Fatalf("code=%d items=%d", rec.Code, len(sub.items))
	}
}

func TestBackpressureIsSignalledToCapture(t *testing.T) {
	s, m := build(t, &stubSubmitter{err: pipeline.ErrQueueFull}, io.Discard)
	rec := post(s, `[{"method":"GET","path":"/a"},{"method":"GET","path":"/b"}]`)
	if rec.Code != 503 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("a fully saturated agent must ask the probe to retry: %d", rec.Code)
	}
	var res map[string]int
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res["dropped"] != 2 || res["accepted"] != 0 {
		t.Fatalf("%v", res)
	}
	_ = m
}

func TestIntakeTokenProtectsEndpoints(t *testing.T) {
	s, _ := build(t, &stubSubmitter{}, io.Discard)
	s.Token = secret(t, "intake-secret")
	body := `[{"method":"GET","path":"/a"}]`
	if rec := post(s, body); rec.Code != 401 {
		t.Fatalf("no token -> %d", rec.Code)
	}
	if rec := post(s, body, "Authorization", "Bearer wrong"); rec.Code != 401 {
		t.Fatalf("wrong token -> %d", rec.Code)
	}
	if rec := post(s, body, "Authorization", "Bearer intake-secret"); rec.Code != 202 {
		t.Fatalf("right token -> %d", rec.Code)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/rules", nil))
	if rec.Code != 401 {
		t.Fatalf("/rules must be protected, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 {
		t.Fatal("health must stay open for orchestrators")
	}
}

func secret(t *testing.T, v string) config.Secret {
	t.Helper()
	c, err := config.Load(func(k string) string {
		return map[string]string{"AGENT_TENANT_ID": "t", "AGENT_ID": "a", "AGENT_INTAKE_TOKEN": v}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	return c.IntakeToken
}

func TestMetricsEndpoint(t *testing.T) {
	s, _ := build(t, &stubSubmitter{}, io.Discard)
	post(s, `[{"method":"GET","path":"/a"}]`)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	out := rec.Body.String()
	for _, want := range []string{"shadowapi_agent_events_observed_total 1", "shadowapi_agent_events_normalized_total 1",
		"shadowapi_agent_events_sent_total", "shadowapi_agent_events_dropped_total", "shadowapi_agent_send_retries_total",
		"shadowapi_agent_send_duration_seconds_bucket", "shadowapi_agent_uptime_seconds"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

// End to end: intake -> normalisation -> real pipeline -> legacy sink -> fake control plane.
func TestEndToEndLegacyForwarding(t *testing.T) {
	got := make(chan []transport.LegacyEvent, 1)
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "k" {
			w.WriteHeader(401)
			return
		}
		var b []transport.LegacyEvent
		_ = json.NewDecoder(r.Body).Decode(&b)
		got <- b
		w.WriteHeader(202)
	}))
	defer cp.Close()
	s, m := build(t, nil, io.Discard)
	client, _ := transport.NewHTTPClient(config.Transport{RequestTO: 2 * time.Second}, 1)
	pipe, err := pipeline.New(pipeline.Options{QueueSize: 10, Workers: 1, BatchMaxEvents: 10, BatchMaxBytes: 1 << 20,
		FlushInterval: 10 * time.Millisecond, MaxAttempts: 2, BackoffBase: time.Millisecond, BackoffMax: 2 * time.Millisecond,
		Sink: &transport.LegacySink{HTTP: client, BaseURL: cp.URL, UserAgent: "t", Credential: func() string { return "k" }}, Metrics: m})
	if err != nil {
		t.Fatal(err)
	}
	s.Pipeline = pipe
	pipe.Start(context.Background())
	post(s, `[{"method":"GET","path":"/users/9?email=a@b.co","status":200,"authorization":"`+tok(`{"sub":"1"}`)+`"}]`)
	if lost := pipe.Shutdown(5 * time.Second); lost != 0 {
		t.Fatalf("lost %d", lost)
	}
	select {
	case b := <-got:
		raw, _ := json.Marshal(b)
		if len(b) != 1 || b[0].Path != "/users/{id}" || !b[0].Bola.Violation || b[0].Subject == "1" {
			t.Fatalf("unexpected forwarded batch %s", raw)
		}
		for _, leak := range []string{"a@b.co", "Bearer", "authorization", `"9"`, "/users/9"} {
			if strings.Contains(string(raw), leak) {
				t.Fatalf("%q leaked to the control plane: %s", leak, raw)
			}
		}
	default:
		t.Fatal("nothing forwarded")
	}
	if m.Sent.Value() != 1 {
		t.Fatalf("sent=%d", m.Sent.Value())
	}
}

func TestDecideEndpoint(t *testing.T) {
	s, m := build(t, &stubSubmitter{}, io.Discard)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/decide", strings.NewReader(`{"method":"GET","path":"/x"}`)))
	if rec.Code != 404 {
		t.Fatalf("without a policy store /decide does not exist, got %d", rec.Code)
	}
	key := []byte(strings.Repeat("ab", 32))
	store, err := policy.NewStore(policy.Options{TenantID: "tenant-1", AgentID: "agent-1", Key: key, Enforcement: true})
	if err != nil {
		t.Fatal(err)
	}
	s.Policy = store
	s.Pseudo, _ = normalize.NewPseudonymizer(bytes.Repeat([]byte("k"), 32), "tenant-1", "k1")
	who := s.Pseudo.Ref("principal", "mallory")
	now := time.Now().UTC()
	p := policy.Signed{PolicyID: "p1", Version: 1, Kind: policy.KindBlockPrincipal, Mode: policy.ModeEnforce,
		Spec:      `{"principal_ref":"` + who + `","route":"/users/{id}"}`,
		NotBefore: now.Add(-time.Minute).Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano)}
	p.Signature = policy.Sign(key, "tenant-1", "agent-1", p)
	if _, err := store.Apply(policy.Envelope{TenantID: "tenant-1", AgentID: "agent-1", Policies: []policy.Signed{p}}); err != nil {
		t.Fatal(err)
	}
	ask := func(body string) policy.Decision {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/decide", strings.NewReader(body)))
		var d policy.Decision
		_ = json.Unmarshal(rec.Body.Bytes(), &d)
		return d
	}
	if d := ask(`{"method":"get","path":"/users/42?x=1","subject":"mallory"}`); d.Action != "block" || !d.Enforced {
		t.Fatalf("subject must be pseudonymised locally and matched: %+v", d)
	}
	if d := ask(`{"method":"GET","route":"/users/{id}","principal_ref":"` + who + `"}`); d.Action != "block" {
		t.Fatalf("%+v", d)
	}
	if d := ask(`{"method":"GET","path":"/users/42","subject":"alice"}`); d.Action != "allow" {
		t.Fatalf("other principals pass: %+v", d)
	}
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/decide", strings.NewReader(`{"method":"GET","path":"no-slash"}`)))
	if rec.Code != 400 {
		t.Fatalf("malformed path -> %d", rec.Code)
	}
	if m.PolicyDecisions.With("block").Value() != 2 || m.PolicyDecisions.With("allow").Value() != 1 {
		t.Fatal("decisions must be counted")
	}
	s.Token = secret(t, "tok")
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/decide", strings.NewReader(`{"method":"GET","path":"/a"}`)))
	if rec.Code != 401 {
		t.Fatalf("/decide must honour the intake token, got %d", rec.Code)
	}
}
