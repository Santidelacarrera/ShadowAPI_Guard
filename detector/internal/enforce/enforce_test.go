package enforce

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/normalize"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/policy"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/telemetry"
)

// ---- masking ---------------------------------------------------------------------------------------------------------

func TestMaskJSON(t *testing.T) {
	cases := []struct {
		name, in, want string
		fields         []string
		n              int
	}{
		{"top level", `{"id":1,"salary":9500000,"name":"n"}`, `{"id":1,"name":"n","salary":"[MASKED]"}`, []string{"salary"}, 1},
		{"nested", `{"user":{"email":"a@b.co","id":7}}`, `{"user":{"email":"[MASKED]","id":7}}`, []string{"user.email"}, 1},
		{"array elements", `{"items":[{"p":1,"q":2},{"p":3}]}`, `{"items":[{"p":"[MASKED]","q":2},{"p":"[MASKED]"}]}`, []string{"items[].p"}, 2},
		{"whole array of scalars", `{"tokens":["a","b"]}`, `{"tokens":["[MASKED]","[MASKED]"]}`, []string{"tokens[]"}, 2},
		{"root array", `[{"s":1},{"s":2}]`, `[{"s":"[MASKED]"},{"s":"[MASKED]"}]`, []string{"s"}, 2},
		{"missing path is a no-op", `{"a":1}`, `{"a":1}`, []string{"zzz", "a.b.c"}, 0},
		{"big numbers keep their digits", `{"id":12345678901234567890,"x":1.50}`, `{"id":12345678901234567890,"x":"[MASKED]"}`, []string{"x"}, 1},
		{"no html escaping", `{"a":"<b>&","s":1}`, `{"a":"<b>&","s":"[MASKED]"}`, []string{"s"}, 1},
		{"malformed paths ignored", `{"a":1}`, `{"a":1}`, []string{"", "a..b", "[]"}, 0},
	}
	for _, c := range cases {
		got, n, err := MaskJSON([]byte(c.in), c.fields)
		if err != nil || string(got) != c.want || n != c.n {
			t.Errorf("%s: got %s (%d, %v), want %s (%d)", c.name, got, n, err, c.want, c.n)
		}
	}
	for _, bad := range []string{`{"a":`, `not json`, `{"a":1} {"b":2}`, ``} {
		if _, _, err := MaskJSON([]byte(bad), []string{"a"}); err == nil {
			t.Errorf("%q must be an error: an unparseable body is never forwarded", bad)
		}
	}
}

// ---- proxy -----------------------------------------------------------------------------------------------------------

var key = []byte(strings.Repeat("ab", 32))

func apply(t *testing.T, s *policy.Store, ps ...policy.Signed) {
	t.Helper()
	now := time.Now().UTC()
	for i := range ps {
		ps[i].NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
		ps[i].ExpiresAt = now.Add(time.Hour).Format(time.RFC3339Nano)
		ps[i].Signature = policy.Sign(key, "t1", "a1", ps[i])
	}
	if _, err := s.Apply(policy.Envelope{TenantID: "t1", AgentID: "a1", Policies: ps}); err != nil {
		t.Fatal(err)
	}
}

type harness struct {
	proxy    *httptest.Server
	upstream *httptest.Server
	store    *policy.Store
	pseudo   *normalize.Pseudonymizer
	metrics  *telemetry.Metrics
	mu       sync.Mutex
	obs      []Observation
	hits     int
	handler  http.HandlerFunc
}

func newHarness(t *testing.T, enforcement, capture bool, maxBody int64) *harness {
	t.Helper()
	h := &harness{metrics: telemetry.New()}
	h.handler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":1,"internal_salary":9500000,"user":{"email":"a@b.co","name":"n"},"seen_auth":"`+r.Header.Get("Authorization")+`"}`)
	}
	h.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.hits++
		h.mu.Unlock()
		h.handler(w, r)
	}))
	t.Cleanup(h.upstream.Close)
	var err error
	h.store, err = policy.NewStore(policy.Options{TenantID: "t1", AgentID: "a1", Key: key, Enforcement: enforcement})
	if err != nil {
		t.Fatal(err)
	}
	h.pseudo, _ = normalize.NewPseudonymizer(bytes.Repeat([]byte("k"), 32), "t1", "k1")
	up, _ := url.Parse(h.upstream.URL)
	p, err := New(Options{Upstream: up, Store: h.store, Pseudo: h.pseudo, Metrics: h.metrics, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		MaxBodyBytes: maxBody, CaptureBodies: capture,
		Subject: func(a string) string { return strings.TrimPrefix(a, "Bearer user:") },
		Observe: func(o Observation) { h.mu.Lock(); h.obs = append(h.obs, o); h.mu.Unlock() }})
	if err != nil {
		t.Fatal(err)
	}
	h.proxy = httptest.NewServer(p)
	t.Cleanup(h.proxy.Close)
	return h
}

func (h *harness) get(path string, hdr ...string) (*http.Response, string) {
	req, _ := http.NewRequest("GET", h.proxy.URL+path, nil)
	for i := 0; i < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (h *harness) upstreamHits() int { h.mu.Lock(); defer h.mu.Unlock(); return h.hits }

func TestPassThroughForwardsEverythingAndObserves(t *testing.T) {
	h := newHarness(t, true, false, 1<<20)
	resp, body := h.get("/orders/42?page=2", "Authorization", "Bearer user:alice", "X-Request-Id", "req-9")
	if resp.StatusCode != 200 || !strings.Contains(body, `"seen_auth":"Bearer user:alice"`) {
		t.Fatalf("the upstream must receive the original Authorization: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "9500000") {
		t.Fatal("without policies the response is untouched")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.obs) != 1 || h.obs[0].Status != 200 || h.obs[0].Path != "/orders/42?page=2" || h.obs[0].RequestID != "req-9" ||
		h.obs[0].Authorization != "Bearer user:alice" || h.obs[0].RespBody != "" {
		t.Fatalf("observation = %+v", h.obs)
	}
}

func TestBlockPolicyStopsTheRequestBeforeTheService(t *testing.T) {
	h := newHarness(t, true, false, 1<<20)
	who := h.pseudo.Ref("principal", "mallory")
	apply(t, h.store, policy.Signed{PolicyID: "p1", Version: 1, Kind: policy.KindBlockPrincipal, Mode: policy.ModeEnforce,
		Spec: `{"principal_ref":"` + who + `","route":"/users/{id}"}`})
	resp, body := h.get("/users/5", "Authorization", "Bearer user:mallory")
	if resp.StatusCode != 403 || resp.Header.Get("X-ShadowAPI-Policy") != "p1" || strings.Contains(body, "mallory") {
		t.Fatalf("blocked request: %d %s", resp.StatusCode, body)
	}
	if h.upstreamHits() != 0 {
		t.Fatal("the service must never see a blocked request")
	}
	if resp, _ := h.get("/users/5", "Authorization", "Bearer user:alice"); resp.StatusCode != 200 {
		t.Fatal("other principals pass")
	}
	if resp, _ := h.get("/health"); resp.StatusCode != 200 {
		t.Fatal("other routes pass")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.obs[0].Status != 403 {
		t.Fatalf("a refused request is still observed with its real status: %+v", h.obs[0])
	}
	if h.metrics.PolicyDecisions.With("block").Value() != 1 {
		t.Fatal("decision not counted")
	}
}

func TestMonitorModeAndPassiveStoresNeverBlock(t *testing.T) {
	for name, st := range map[string]struct {
		enforcement bool
		mode        string
	}{
		"monitor policy on an enforcing proxy": {true, policy.ModeMonitor},
		"enforce policy on a passive store":    {false, policy.ModeEnforce},
	} {
		h := newHarness(t, st.enforcement, false, 1<<20)
		apply(t, h.store, policy.Signed{PolicyID: "p", Version: 1, Kind: policy.KindBlockRoute, Mode: st.mode, Spec: `{"method":"*","route":"/admin"}`})
		if resp, _ := h.get("/admin"); resp.StatusCode != 200 {
			t.Errorf("%s: advisory policies must not block, got %d", name, resp.StatusCode)
		}
	}
}

func TestRateLimit(t *testing.T) {
	h := newHarness(t, true, false, 1<<20)
	apply(t, h.store, policy.Signed{PolicyID: "rl", Version: 1, Kind: policy.KindRateLimit, Mode: policy.ModeEnforce,
		Spec: `{"method":"*","route":"/orders/{id}","limit_per_minute":2}`})
	codes := []int{}
	for i := 0; i < 4; i++ {
		resp, _ := h.get("/orders/1", "Authorization", "Bearer user:alice")
		codes = append(codes, resp.StatusCode)
		if resp.StatusCode == 429 && resp.Header.Get("Retry-After") == "" {
			t.Fatal("429 needs Retry-After")
		}
	}
	if codes[0] != 200 || codes[1] != 200 || codes[2] != 429 || codes[3] != 429 {
		t.Fatalf("codes = %v", codes)
	}
	if resp, _ := h.get("/orders/1", "Authorization", "Bearer user:bob"); resp.StatusCode != 200 {
		t.Fatal("limits are per principal")
	}
}

func maskPolicy() policy.Signed {
	return policy.Signed{PolicyID: "m", Version: 1, Kind: policy.KindMaskField, Mode: policy.ModeEnforce,
		Spec: `{"method":"GET","route":"/orders/{id}","direction":"response","fields":["internal_salary","user.email"]}`}
}

func TestResponseMaskingIsAppliedInline(t *testing.T) {
	h := newHarness(t, true, false, 1<<20)
	apply(t, h.store, maskPolicy())
	resp, body := h.get("/orders/42")
	if resp.StatusCode != 200 || strings.Contains(body, "9500000") || strings.Contains(body, "a@b.co") {
		t.Fatalf("sensitive values reached the client: %s", body)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil || doc["internal_salary"] != "[MASKED]" || doc["id"].(float64) != 1 {
		t.Fatalf("%v %v", doc, err)
	}
	if resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Fatalf("Content-Length must describe the rewritten body: %s vs %d", resp.Header.Get("Content-Length"), len(body))
	}
	if h.metrics.PolicyDecisions.With("mask").Value() != 1 {
		t.Fatal("masking must be counted")
	}
	if _, body := h.get("/orders/42", "X-Other", "1"); !strings.Contains(body, "[MASKED]") {
		t.Fatal("every request is masked")
	}
	// a different route is untouched
	h.handler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"internal_salary":1}`)
	}
	if _, body := h.get("/other"); !strings.Contains(body, `"internal_salary":1`) {
		t.Fatalf("other routes pass untouched: %s", body)
	}
}

func TestMaskingFailsSecure(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter, r *http.Request){
		"malformed json": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"internal_salary": 1`)
		},
		"gzip encoded": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			_, _ = zw.Write([]byte(`{"internal_salary":1}`))
			_ = zw.Close()
		},
		"too large": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"internal_salary":1,"pad":"`+strings.Repeat("x", 5000)+`"}`)
		},
		"chunked too large": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			f := w.(http.Flusher)
			_, _ = io.WriteString(w, `{"internal_salary":1,"pad":"`)
			f.Flush()
			_, _ = io.WriteString(w, strings.Repeat("x", 5000)+`"}`)
		},
	}
	for name, handler := range cases {
		h := newHarness(t, true, false, 2048)
		h.handler = handler
		apply(t, h.store, maskPolicy())
		resp, body := h.get("/orders/1")
		if resp.StatusCode != 502 || strings.Contains(body, "internal_salary") {
			t.Errorf("%s: must withhold the response, got %d %q", name, resp.StatusCode, body)
		}
		h.mu.Lock()
		if h.obs[0].Status != 502 {
			t.Errorf("%s: observed status %d", name, h.obs[0].Status)
		}
		h.mu.Unlock()
	}
	// non-JSON responses have nothing structured to mask: they pass
	h := newHarness(t, true, false, 2048)
	h.handler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "plain")
	}
	apply(t, h.store, maskPolicy())
	if resp, body := h.get("/orders/1"); resp.StatusCode != 200 || body != "plain" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestBodyCaptureForObservationDoesNotChangeTheResponse(t *testing.T) {
	h := newHarness(t, true, true, 1<<20)
	apply(t, h.store, maskPolicy())
	_, body := h.get("/orders/1", "Authorization", "Bearer user:alice")
	h.mu.Lock()
	defer h.mu.Unlock()
	if strings.Contains(body, "9500000") {
		t.Fatal("client must get the masked body")
	}
	// the agent observes the real response (its pipeline redacts it before anything leaves the host)
	if !strings.Contains(h.obs[0].RespBody, "9500000") {
		t.Fatalf("observation should carry the upstream body: %q", h.obs[0].RespBody)
	}
	// oversize bodies are streamed, not captured
	h2 := newHarness(t, true, true, 1024)
	h2.handler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"pad":"`+strings.Repeat("x", 4000)+`"}`)
	}
	_, big := h2.get("/x")
	if len(big) < 4000 || h2.obs[0].RespBody != "" {
		t.Fatalf("len=%d captured=%d", len(big), len(h2.obs[0].RespBody))
	}
}

func TestUpstreamFailureIsABadGatewayAndIsObserved(t *testing.T) {
	h := newHarness(t, true, false, 1<<20)
	h.upstream.Close()
	resp, body := h.get("/x")
	if resp.StatusCode != 502 || strings.Contains(body, "127.0.0.1") {
		t.Fatalf("%d %s: errors must not leak the upstream address", resp.StatusCode, body)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.obs[0].Status != 502 {
		t.Fatal("observed status")
	}
}

func TestEncodedTargetsAreForwardedAndRoutedByTheirEncodedForm(t *testing.T) {
	// Go's server rejects raw control characters before the handler runs; percent-encoded ones are legal and are routed as sent.
	h := newHarness(t, true, false, 1<<20)
	apply(t, h.store, policy.Signed{PolicyID: "b", Version: 1, Kind: policy.KindBlockRoute, Mode: policy.ModeEnforce, Spec: `{"method":"*","route":"/a%20b"}`})
	if resp, _ := h.get("/a%20b"); resp.StatusCode != 403 {
		t.Fatalf("the encoded target must match its policy, got %d", resp.StatusCode)
	}
	if resp, _ := h.get("/a/b"); resp.StatusCode != 200 {
		t.Fatal("a different target passes")
	}
}

func TestNewValidatesOptions(t *testing.T) {
	st, _ := policy.NewStore(policy.Options{TenantID: "t", AgentID: "a", Key: key})
	m := telemetry.New()
	ok, _ := url.Parse("http://svc:8080")
	obs := func(Observation) {}
	for name, o := range map[string]Options{
		"no upstream": {Store: st, Metrics: m, Observe: obs, MaxBodyBytes: 4096},
		"ftp":         {Upstream: mustURL("ftp://x"), Store: st, Metrics: m, Observe: obs, MaxBodyBytes: 4096},
		"userinfo":    {Upstream: mustURL("http://u:p@x"), Store: st, Metrics: m, Observe: obs, MaxBodyBytes: 4096},
		"no store":    {Upstream: ok, Metrics: m, Observe: obs, MaxBodyBytes: 4096},
		"tiny limit":  {Upstream: ok, Store: st, Metrics: m, Observe: obs, MaxBodyBytes: 10},
		"no observer": {Upstream: ok, Store: st, Metrics: m, MaxBodyBytes: 4096},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }

func TestConcurrentRequests(t *testing.T) {
	h := newHarness(t, true, false, 1<<20)
	apply(t, h.store, maskPolicy())
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if _, body := h.get("/orders/1"); strings.Contains(body, "9500000") {
					t.Error("leak under concurrency")
					return
				}
			}
		}()
	}
	wg.Wait()
}
