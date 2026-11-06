package policy

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/telemetry"
)

var (
	key  = []byte(strings.Repeat("ab", 32))
	t0   = time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	spec = `{"limit_per_minute":5,"method":"*","principal_ref":"0123456789abcdef0123456789abcdef","route":"/accounts/{id}"}`
)

func signed(id string, version int, kind, mode, spec string) Signed {
	p := Signed{PolicyID: id, Version: version, Kind: kind, Mode: mode, Spec: spec,
		NotBefore: t0.Add(-time.Hour).Format(time.RFC3339Nano), ExpiresAt: t0.Add(time.Hour).Format(time.RFC3339Nano)}
	p.Signature = Sign(key, "tenant-1", "agent-1", p)
	return p
}

func store(t *testing.T, enforcement bool) (*Store, *time.Time) {
	t.Helper()
	now := t0
	s, err := NewStore(Options{TenantID: "tenant-1", AgentID: "agent-1", Key: key, Enforcement: enforcement, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return s, &now
}

func env(ps ...Signed) Envelope {
	return Envelope{TenantID: "tenant-1", AgentID: "agent-1", Policies: ps}
}

// TestSignatureMatchesControlPlane pins the message layout shared with control-plane/app/saas/policies.py.
// The expected value was produced by the Python implementation.
func TestSignatureMatchesControlPlane(t *testing.T) {
	p := Signed{PolicyID: "11111111-1111-4111-8111-111111111111", Version: 3, Kind: "rate_limit", Mode: "enforce", Spec: spec,
		NotBefore: "2026-11-06T10:00:00.000000Z", ExpiresAt: "2026-11-07T10:00:00.000000Z"}
	const want = "f3592876910347ec573c68f84336e45cdbdedca9f6cbc510cf50d88c2f7f7f56"
	if got := Sign(key, "tenant-1", "agent-1", p); got != want {
		t.Fatalf("signature layout diverged from the server:\n got %s\nwant %s", got, want)
	}
}

func TestRejectsTamperedOrForeignPolicies(t *testing.T) {
	s, _ := store(t, false)
	p := signed("p1", 1, KindBlockRoute, ModeEnforce, `{"method":"*","route":"/admin"}`)
	bad := p
	bad.Spec = `{"method":"*","route":"/"}`
	acks, err := s.Apply(env(bad))
	if err != nil || len(acks) != 1 || acks[0].State != "rejected" || s.Count() != 0 {
		t.Fatalf("tampered spec must be rejected: %v %+v", err, acks)
	}
	foreign := p
	foreign.Signature = strings.ToUpper(foreign.Signature[:10]) + foreign.Signature[10:]
	if acks, _ := s.Apply(env(foreign)); acks[0].State != "rejected" {
		t.Fatal("altered signature accepted")
	}
	if _, err := s.Apply(Envelope{TenantID: "tenant-2", AgentID: "agent-1", Policies: []Signed{p}}); err != ErrScope {
		t.Fatalf("an envelope for another tenant must be refused, got %v", err)
	}
	if _, err := s.Apply(Envelope{TenantID: "tenant-1", AgentID: "agent-9", Policies: []Signed{p}}); err != ErrScope {
		t.Fatalf("an envelope for another agent must be refused, got %v", err)
	}
	other := Signed{}
	other = p
	other.Signature = hexSig([]byte(strings.Repeat("zz", 32)), p)
	if acks, _ := s.Apply(env(other)); acks[0].State != "rejected" {
		t.Fatal("signature made with another key accepted")
	}
}

func hexSig(k []byte, p Signed) string { return Sign(k, "tenant-1", "agent-1", p) }

func TestPassiveAgentNeverClaimsEnforcement(t *testing.T) {
	s, _ := store(t, false)
	acks, _ := s.Apply(env(signed("p1", 1, KindBlockRoute, ModeEnforce, `{"method":"*","route":"/admin"}`)))
	if acks[0].State != "applied" || acks[0].Enforced || !strings.Contains(acks[0].Detail, "advisory") {
		t.Fatalf("a passive agent must say it did not enforce: %+v", acks[0])
	}
	d := s.Decide("GET", "/admin", "")
	if d.Action != ActionMonitor || d.Enforced || !strings.Contains(d.Reason, "advisory") {
		t.Fatalf("decision must not say block without an enforcement path: %+v", d)
	}
}

func TestEnforcingAgentBlocksOnlyEnforceModePolicies(t *testing.T) {
	s, _ := store(t, true)
	acks, _ := s.Apply(env(signed("p1", 1, KindBlockRoute, ModeEnforce, `{"method":"*","route":"/admin"}`),
		signed("p2", 1, KindBlockRoute, ModeMonitor, `{"method":"*","route":"/shadow"}`)))
	enforced := map[string]bool{}
	for _, a := range acks {
		enforced[a.PolicyID] = a.Enforced
	}
	if !enforced["p1"] || enforced["p2"] {
		t.Fatalf("acks = %+v", acks)
	}
	if d := s.Decide("GET", "/admin", ""); d.Action != ActionBlock || !d.Enforced || d.PolicyID != "p1" {
		t.Fatalf("%+v", d)
	}
	if d := s.Decide("GET", "/shadow", ""); d.Action != ActionMonitor || d.Enforced {
		t.Fatalf("monitor-mode policy must never block: %+v", d)
	}
	if d := s.Decide("GET", "/other", ""); d.Action != ActionAllow {
		t.Fatalf("%+v", d)
	}
}

func TestMatching(t *testing.T) {
	s, _ := store(t, true)
	pr := "0123456789abcdef0123456789abcdef"
	s.Apply(env(
		signed("route", 1, KindBlockRoute, ModeEnforce, `{"method":"DELETE","route":"/users/{id}"}`),
		signed("who", 1, KindBlockPrincipal, ModeEnforce, `{"principal_ref":"`+pr+`","route":"/accounts/{id}"}`)))
	cases := []struct {
		method, route, who, want string
	}{
		{"DELETE", "/users/{id}", "", ActionBlock}, {"GET", "/users/{id}", "", ActionAllow}, {"DELETE", "/users/{id}/orders", "", ActionAllow},
		{"GET", "/accounts/{id}", pr, ActionBlock}, {"GET", "/accounts/{id}", "ffffffffffffffffffffffffffffffff", ActionAllow},
		{"GET", "/accounts/{id}", "", ActionAllow},
	}
	for _, c := range cases {
		if d := s.Decide(c.method, c.route, c.who); d.Action != c.want {
			t.Errorf("%s %s %q -> %s, want %s", c.method, c.route, c.who, d.Action, c.want)
		}
	}
}

func TestRateLimitPerPrincipalWindow(t *testing.T) {
	s, now := store(t, true)
	s.Apply(env(signed("rl", 1, KindRateLimit, ModeEnforce, `{"method":"*","route":"/accounts/{id}","limit_per_minute":3}`)))
	for i := 0; i < 3; i++ {
		if d := s.Decide("GET", "/accounts/{id}", "alice"); d.Action != ActionAllow {
			t.Fatalf("request %d should pass: %+v", i, d)
		}
	}
	if d := s.Decide("GET", "/accounts/{id}", "alice"); d.Action != ActionRateLimit {
		t.Fatalf("4th request must be limited: %+v", d)
	}
	if d := s.Decide("GET", "/accounts/{id}", "bob"); d.Action != ActionAllow {
		t.Fatal("limits are per principal")
	}
	*now = now.Add(61 * time.Second)
	if d := s.Decide("GET", "/accounts/{id}", "alice"); d.Action != ActionAllow {
		t.Fatal("the window must reset")
	}
}

func TestAntiRollbackExpiryAndRevocation(t *testing.T) {
	s, now := store(t, true)
	v2 := signed("p", 2, KindBlockRoute, ModeEnforce, `{"method":"*","route":"/v2"}`)
	s.Apply(env(v2))
	old := signed("p", 1, KindBlockRoute, ModeEnforce, `{"method":"*","route":"/v1"}`)
	if acks, _ := s.Apply(env(old)); len(acks) != 1 || acks[0].State != "rejected" || s.Decide("GET", "/v1", "").Action != ActionAllow {
		t.Fatalf("an older, validly signed version is a replay: %+v", acks)
	}
	if s.Decide("GET", "/v2", "").Action != ActionBlock {
		t.Fatal("v2 must stay live")
	}
	// the server stops delivering a policy (expired/withdrawn): it disappears
	s.Apply(env())
	if s.Count() != 0 || s.Decide("GET", "/v2", "").Action != ActionAllow {
		t.Fatal("a policy missing from the envelope must be removed")
	}
	// revoked at version 2 => v2 and anything older can never come back
	s.Apply(Envelope{TenantID: "tenant-1", AgentID: "agent-1", Revoked: []Ref{{PolicyID: "p", Version: 2}}})
	s.Apply(env(v2))
	if s.Count() != 0 {
		t.Fatal("a revoked version must not be re-applied")
	}
	if s.Apply(env(signed("p", 3, KindBlockRoute, ModeEnforce, `{"method":"*","route":"/v3"}`))); s.Count() != 1 {
		t.Fatal("a newer version after revocation is allowed (rollback is a new version)")
	}
	// local expiry even if the server keeps sending it
	*now = now.Add(2 * time.Hour)
	if s.Decide("GET", "/v3", "").Action != ActionAllow {
		t.Fatal("expired policies must not match")
	}
	acks, _ := s.Apply(env(signed("late", 1, KindBlockRoute, ModeEnforce, `{"route":"/x"}`)))
	if len(acks) != 0 || s.Count() != 0 {
		t.Fatal("an already expired policy is ignored")
	}
}

func TestNotYetValidAndMalformed(t *testing.T) {
	s, _ := store(t, true)
	future := signed("f", 1, KindBlockRoute, ModeEnforce, `{"route":"/x"}`)
	future.NotBefore = t0.Add(2 * time.Hour).Format(time.RFC3339Nano)
	future.Signature = Sign(key, "tenant-1", "agent-1", future)
	badTime := signed("b", 1, KindBlockRoute, ModeEnforce, `{"route":"/x"}`)
	badTime.ExpiresAt = "tomorrow"
	badTime.Signature = Sign(key, "tenant-1", "agent-1", badTime)
	badSpec := signed("s", 1, KindBlockRoute, ModeEnforce, `{not json`)
	badMode := signed("m", 1, KindBlockRoute, "destroy", `{"route":"/x"}`)
	badLimit := signed("l", 1, KindRateLimit, ModeEnforce, `{"route":"/x","limit_per_minute":0}`)
	acks, _ := s.Apply(env(future, badTime, badSpec, badMode, badLimit))
	states := map[string]string{}
	for _, a := range acks {
		states[a.PolicyID] = a.State
	}
	if s.Count() != 0 || states["b"] != "rejected" || states["s"] != "rejected" || states["m"] != "rejected" || states["l"] != "rejected" {
		t.Fatalf("states = %v count=%d", states, s.Count())
	}
}

func TestUnsupportedKindsAreReportedNotGuessed(t *testing.T) {
	s, _ := store(t, false)
	acks, _ := s.Apply(env(signed("mask", 1, KindMaskField, ModeEnforce, `{"route":"/a","fields":["x"]}`),
		signed("alien", 1, "teleport", ModeEnforce, `{}`)))
	if len(acks) != 2 || acks[0].State != "unsupported" || acks[1].State != "unsupported" || s.Count() != 0 {
		t.Fatalf("%+v", acks)
	}
	if !strings.Contains(acks[0].Detail, "inline enforcement proxy") {
		t.Fatal("the reason for not masking must be explicit")
	}
}

func TestMaskFieldsOnlyForAnEnforcementPoint(t *testing.T) {
	s, _ := store(t, true)
	acks, _ := s.Apply(env(
		signed("m1", 1, KindMaskField, ModeEnforce, `{"method":"GET","route":"/orders/{id}","direction":"response","fields":["internal_salary","user.email"]}`),
		signed("m2", 1, KindMaskField, ModeEnforce, `{"method":"*","route":"/orders/{id}","fields":["internal_salary","tags[].secret"]}`),
		signed("m3", 1, KindMaskField, ModeMonitor, `{"method":"*","route":"/orders/{id}","fields":["monitor_only"]}`),
		signed("bad", 1, KindMaskField, ModeEnforce, `{"route":"/x","fields":[]}`)))
	st := map[string]string{}
	for _, a := range acks {
		st[a.PolicyID] = a.State
		if a.PolicyID == "m1" && !a.Enforced {
			t.Fatal("an enforcement point must report enforced=true for an enforce-mode mask")
		}
		if a.PolicyID == "m3" && a.Enforced {
			t.Fatal("monitor mode is never enforced")
		}
	}
	if st["m1"] != "applied" || st["bad"] != "rejected" {
		t.Fatalf("%v", st)
	}
	got := strings.Join(s.MaskFields("GET", "/orders/{id}"), ",")
	if got != "internal_salary,user.email,tags[].secret" && got != "internal_salary,tags[].secret,user.email" && got != "tags[].secret,internal_salary,user.email" {
		t.Fatalf("union of enforce-mode fields expected, got %s", got)
	}
	if strings.Contains(got, "monitor_only") {
		t.Fatal("monitor-mode masks must not be applied")
	}
	if len(s.MaskFields("POST", "/orders/{id}")) != 2 || len(s.MaskFields("GET", "/other")) != 0 {
		t.Fatal("method/route matching")
	}
	if d := s.Decide("GET", "/orders/{id}", ""); d.Action != ActionAllow {
		t.Fatalf("masking is not a request verdict: %+v", d)
	}
	passive, _ := store(t, false)
	passive.Apply(env(signed("m1", 1, KindMaskField, ModeEnforce, `{"route":"/a","fields":["x"]}`)))
	if passive.MaskFields("GET", "/a") != nil || passive.Enforcing() {
		t.Fatal("a passive agent never masks")
	}
}

func TestNewStoreValidation(t *testing.T) {
	if _, err := NewStore(Options{TenantID: "t", AgentID: "a", Key: []byte("short")}); err == nil {
		t.Fatal("weak keys must be refused")
	}
	if _, err := NewStore(Options{Key: key}); err == nil {
		t.Fatal("identity is mandatory")
	}
}

func TestConcurrentDecideAndApply(t *testing.T) {
	s, _ := store(t, true)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				s.Decide("GET", "/accounts/{id}", "p")
				if i%50 == 0 {
					s.Apply(env(signed("p", i+1, KindRateLimit, ModeEnforce, `{"method":"*","route":"/accounts/{id}","limit_per_minute":100}`)))
					s.Active()
				}
			}
		}(g)
	}
	wg.Wait()
}

// ---- syncer against a fake SaaS ---------------------------------------------------------------------------------------

type fakeSaaS struct {
	mu   sync.Mutex
	env  Envelope
	acks []Ack
	hits int
	auth []string
	fail bool
}

func (f *fakeSaaS) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/agent/policies", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits++
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		if f.fail {
			w.WriteHeader(500)
			return
		}
		_ = json.NewEncoder(w).Encode(f.env)
	})
	mux.HandleFunc("POST /v1/agent/policies/ack", func(w http.ResponseWriter, r *http.Request) {
		var a Ack
		_ = json.NewDecoder(r.Body).Decode(&a)
		f.mu.Lock()
		f.acks = append(f.acks, a)
		f.mu.Unlock()
		w.WriteHeader(200)
	})
	return mux
}

func TestSyncerAppliesAcksOnceAndSurvivesOutages(t *testing.T) {
	fs := &fakeSaaS{env: env(signed("p1", 1, KindBlockRoute, ModeEnforce, `{"method":"*","route":"/admin"}`))}
	srv := httptest.NewServer(fs.handler())
	defer srv.Close()
	s, _ := store(t, false)
	m := telemetry.New()
	y := &Syncer{HTTP: srv.Client(), BaseURL: srv.URL, UserAgent: "t", Credential: func() string { return "sak_secret" }, Store: s,
		Interval: time.Hour, Metrics: m, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if err := y.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if err := y.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(fs.acks) != 1 || fs.acks[0].State != "applied" || fs.acks[0].Enforced {
		t.Fatalf("exactly one honest ack expected: %+v", fs.acks)
	}
	if fs.auth[0] != "Bearer sak_secret" || s.Count() != 1 || m.PolicySync.With("ok").Value() != 2 {
		t.Fatalf("auth=%v count=%d", fs.auth, s.Count())
	}
	fs.mu.Lock()
	fs.fail = true
	fs.mu.Unlock()
	if err := y.SyncOnce(ctx); err == nil {
		t.Fatal("a failing SaaS is an error")
	}
	if s.Count() != 1 {
		t.Fatal("verified policies stay in place while the SaaS is unreachable")
	}
}

func TestSyncerRefusesWrongScopeAndGarbage(t *testing.T) {
	fs := &fakeSaaS{env: Envelope{TenantID: "tenant-2", AgentID: "agent-1"}}
	srv := httptest.NewServer(fs.handler())
	defer srv.Close()
	s, _ := store(t, false)
	m := telemetry.New()
	y := &Syncer{HTTP: srv.Client(), BaseURL: srv.URL, Credential: func() string { return "k" }, Store: s, Interval: time.Hour, Metrics: m,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := y.SyncOnce(context.Background()); err != ErrScope || m.PolicyRejected.With("scope").Value() != 1 {
		t.Fatalf("err=%v", err)
	}
	garbage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>")) }))
	defer garbage.Close()
	y.BaseURL = garbage.URL
	y.HTTP = garbage.Client()
	if err := y.SyncOnce(context.Background()); err == nil {
		t.Fatal("garbage must be an error")
	}
}

func TestSyncerRunStopsOnCancel(t *testing.T) {
	fs := &fakeSaaS{env: env()}
	srv := httptest.NewServer(fs.handler())
	defer srv.Close()
	s, _ := store(t, false)
	y := &Syncer{HTTP: srv.Client(), BaseURL: srv.URL, Credential: func() string { return "k" }, Store: s, Interval: 20 * time.Millisecond,
		Metrics: telemetry.New(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { y.Run(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		fs.mu.Lock()
		n := fs.hits
		fs.mu.Unlock()
		if n >= 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
	if fs.hits < 3 {
		t.Fatalf("expected periodic polling, got %d", fs.hits)
	}
}
