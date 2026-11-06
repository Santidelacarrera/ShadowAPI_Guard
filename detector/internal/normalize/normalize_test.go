package normalize

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
)

var fixedNow = time.Date(2026, 11, 6, 14, 30, 0, 0, time.UTC)

func testKey(b byte) []byte { return []byte(strings.Repeat(string([]byte{b}), 32)) }

func newNorm(t *testing.T, mutate func(*Options)) *Normalizer {
	t.Helper()
	p, err := NewPseudonymizer(testKey('k'), "tenant-1", "k1")
	if err != nil {
		t.Fatal(err)
	}
	o := Options{TenantID: "tenant-1", AgentID: "agent-1", ServiceName: "orders-api", Environment: "production",
		HeaderAllowlist: []string{"content-type", "authorization", "cookie"}, ObjectRefs: true, Pseudo: p,
		Now: func() time.Time { return fixedNow }, NewID: func() string { return "123e4567-e89b-42d3-a456-426614174000" }}
	if mutate != nil {
		mutate(&o)
	}
	n, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRouteTemplating(t *testing.T) {
	n := newNorm(t, nil)
	cases := map[string]string{
		"/users/42/orders?x=1":                         "/users/{id}/orders",
		"/items/123e4567-e89b-12d3-a456-426614174000/": "/items/{id}",
		"/o/507f1f77bcf86cd799439011":                  "/o/{id}",
		"/a/-1":                                        "/a/{id}",
		"/health":                                      "/health",
		"/":                                            "/",
		"/users/john@example.com/profile":              "/users/{id}/profile",
		"/users/john%40example.com":                    "/users/{id}",
		"/reset/Zk3p9Qw2Lm8Xv4Tb7Nc1Hd5":               "/reset/{id}",
		"/articles/getting-started-with-golang-in-2026": "/articles/getting-started-with-golang-in-2026",
		"/v1/users#frag": "/v1/users",
	}
	for in, want := range cases {
		ev, err := n.Normalize(Input{Method: "get", Path: in})
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if ev.Request.Route != want {
			t.Errorf("%s -> %s, want %s", in, ev.Request.Route, want)
		}
	}
}

func TestQueryValuesNeverLeave(t *testing.T) {
	n := newNorm(t, nil)
	ev, err := n.Normalize(Input{Method: "GET", Path: "/search?q=john%40example.com&token=SECRETVALUE&page=2&page=3&john@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ev.Request.QueryKeys, ","); got != "page,q,token" {
		t.Fatalf("query keys = %s", got)
	}
	if !ev.Security.CredentialsInQuery {
		t.Fatal("a credential-named parameter must be flagged")
	}
	b, _ := json.Marshal(ev)
	for _, leak := range []string{"SECRETVALUE", "john", "example.com", "page=2"} {
		if strings.Contains(string(b), leak) {
			t.Fatalf("%q leaked: %s", leak, b)
		}
	}
}

func TestSensitiveHeadersNeverForwarded(t *testing.T) {
	n := newNorm(t, nil) // allow-list even *names* authorization and cookie
	ev, err := n.Normalize(Input{Method: "GET", Path: "/a", Headers: map[string]string{
		"content-type": "application/json", "authorization": "Bearer abc.def.ghi", "cookie": "sid=1", "x-api-key": "k"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Request.Headers) != 1 || ev.Request.Headers["content-type"] != "application/json" {
		t.Fatalf("headers = %v", ev.Request.Headers)
	}
	// an allow-listed, harmless header that carries a secret value is dropped
	n2 := newNorm(t, func(o *Options) { o.HeaderAllowlist = []string{"x-trace"} })
	ev, _ = n2.Normalize(Input{Method: "GET", Path: "/a", Headers: map[string]string{"x-trace": "Bearer abcdefgh12345"}})
	if len(ev.Request.Headers) != 0 {
		t.Fatalf("secret-bearing header forwarded: %v", ev.Request.Headers)
	}
}

func TestBodiesOffByDefault(t *testing.T) {
	n := newNorm(t, nil)
	ev, err := n.Normalize(Input{Method: "POST", Path: "/login", Status: 200,
		ReqBody: `{"password":"hunter2","email":"a@b.co"}`, RespBody: `{"token":"eyJabcdef.eyJabcdef.sig"}`})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ev)
	for _, leak := range []string{"hunter2", "a@b.co", "eyJabcdef"} {
		if strings.Contains(string(b), leak) {
			t.Fatalf("body content %q leaked: %s", leak, b)
		}
	}
	if ev.Request.BodySize != len(`{"password":"hunter2","email":"a@b.co"}`) || ev.Response.BodySize == 0 {
		t.Fatalf("sizes must still be reported: %+v %+v", ev.Request, ev.Response)
	}
	if ev.Security.SensitiveDataCaptured {
		t.Fatal("no body captured, flag must be false")
	}
}

func TestBodyCaptureIsRedactedAndFlagged(t *testing.T) {
	n := newNorm(t, func(o *Options) { o.CaptureBodies = true; o.MaxBodyBytes = 256 })
	ev, err := n.Normalize(Input{Method: "POST", Path: "/login", Status: 200,
		ReqBody: `{"password":"hunter2","email":"a@b.co","n":1}`, RespBody: `{"ok":true}`})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ev.Request.BodySample, "hunter2") || strings.Contains(ev.Request.BodySample, "a@b.co") {
		t.Fatalf("sample not redacted: %s", ev.Request.BodySample)
	}
	if !ev.Security.SensitiveDataCaptured || ev.Security.Redactions["secret_field"] != 1 || ev.Security.Redactions["email"] != 1 {
		t.Fatalf("security metadata = %+v", ev.Security)
	}
	ev, _ = n.Normalize(Input{Method: "POST", Path: "/x", ReqBody: strings.Repeat("a", 1000)})
	if len(ev.Request.BodySample) > 256 || !ev.Request.BodyTruncated {
		t.Fatalf("limit not enforced: %d %v", len(ev.Request.BodySample), ev.Request.BodyTruncated)
	}
}

func TestPseudonymisation(t *testing.T) {
	n := newNorm(t, nil)
	a, _ := n.Normalize(Input{Method: "GET", Path: "/users/42", Subject: "42"})
	b, _ := n.Normalize(Input{Method: "GET", Path: "/users/42", Subject: "42"})
	c, _ := n.Normalize(Input{Method: "GET", Path: "/users/43", Subject: "43"})
	if a.Identity.PrincipalRef != b.Identity.PrincipalRef {
		t.Fatal("same identity must map to the same reference (correlation)")
	}
	if a.Identity.PrincipalRef == c.Identity.PrincipalRef {
		t.Fatal("different identities collided")
	}
	if strings.Contains(a.Identity.PrincipalRef, "42") && a.Identity.PrincipalRef == "42" {
		t.Fatal("reference must not be the identifier")
	}
	// the object reference of segment "42" and the principal reference of "42" must differ (domain separation)
	if a.Request.ObjectRefs[0].Ref == a.Identity.PrincipalRef {
		t.Fatal("domain separation failed")
	}
	if a.Request.ObjectRefs[0].Segment != 2 {
		t.Fatalf("segment index = %d", a.Request.ObjectRefs[0].Segment)
	}
	// different tenant, same master key -> unrelated references (tenant isolation)
	p2, _ := NewPseudonymizer(testKey('k'), "tenant-2", "k1")
	if p2.Ref("principal", "42") == a.Identity.PrincipalRef {
		t.Fatal("tenants must not share references")
	}
	// rotated key -> different reference
	p3, _ := NewPseudonymizer(testKey('z'), "tenant-1", "k2")
	if p3.Ref("principal", "42") == a.Identity.PrincipalRef {
		t.Fatal("key rotation must change references")
	}
	if _, err := NewPseudonymizer([]byte("short"), "t", "k"); err == nil {
		t.Fatal("short keys must be refused")
	}
}

func TestNoIdentityWithoutKey(t *testing.T) {
	n := newNorm(t, func(o *Options) { o.Pseudo = nil })
	ev, err := n.Normalize(Input{Method: "GET", Path: "/users/1", Subject: "1"})
	if err != nil {
		t.Fatal(err)
	}
	if ev.Identity != nil || len(ev.Request.ObjectRefs) != 0 {
		t.Fatalf("no key -> no identity data: %+v", ev)
	}
}

func TestRequestOnlyEventsHaveNoResponse(t *testing.T) {
	n := newNorm(t, nil)
	ev, _ := n.Normalize(Input{Method: "GET", Path: "/a", Source: "ebpf"})
	if ev.Response != nil {
		t.Fatal("an unknown status must not be invented")
	}
	ev, _ = n.Normalize(Input{Method: "GET", Path: "/a", Status: 204, ContentType: "text/plain", DurationMS: 12.5})
	if ev.Response.StatusCode != 204 || ev.Timing.DurationMS != 12.5 {
		t.Fatalf("%+v", ev)
	}
}

func TestIdentityAndEnvelopeFields(t *testing.T) {
	n := newNorm(t, func(o *Options) { o.Mode = contract.ModeProxy; o.Direction = contract.DirectionInbound })
	ev, err := n.Normalize(Input{Method: "GET", Path: "/a", Host: "Orders.Internal", RequestID: "req-1", TraceID: "bad id!"})
	if err != nil {
		t.Fatal(err)
	}
	if ev.TenantID != "tenant-1" || ev.AgentID != "agent-1" || ev.Service.Name != "orders-api" || ev.Mode != "proxy" ||
		ev.Direction != "inbound" || ev.Request.Host != "orders.internal" || ev.RequestID != "req-1" || ev.TraceID != "" {
		t.Fatalf("envelope = %+v", ev)
	}
	if ev.EventID != "123e4567-e89b-42d3-a456-426614174000" || ev.ObservedAt != "2026-11-06T14:30:00.000Z" {
		t.Fatalf("id/time = %s %s", ev.EventID, ev.ObservedAt)
	}
}

func TestTimestampSanity(t *testing.T) {
	n := newNorm(t, nil)
	good := float64(fixedNow.Add(-time.Minute).Unix())
	ev, _ := n.Normalize(Input{Method: "GET", Path: "/a", Ts: good})
	if ev.ObservedAt != "2026-11-06T14:29:00.000Z" {
		t.Fatalf("source clock ignored: %s", ev.ObservedAt)
	}
	for _, ts := range []float64{1, float64(fixedNow.Add(24 * time.Hour).Unix())} {
		ev, _ = n.Normalize(Input{Method: "GET", Path: "/a", Ts: ts})
		if ev.ObservedAt != "2026-11-06T14:30:00.000Z" {
			t.Fatalf("bogus clock %v accepted: %s", ts, ev.ObservedAt)
		}
	}
}

func TestMalformedInputsAreRejected(t *testing.T) {
	n := newNorm(t, func(o *Options) { o.MaxPathBytes = 100 })
	cases := map[string]Input{
		"empty method":  {Method: "", Path: "/a"},
		"bad method":    {Method: "G3T", Path: "/a"},
		"no slash":      {Method: "GET", Path: "a"},
		"space in path": {Method: "GET", Path: "/a b"},
		"control char":  {Method: "GET", Path: "/a\x00b"},
		"crlf":          {Method: "GET", Path: "/a\r\nX: y"},
		"too long":      {Method: "GET", Path: "/" + strings.Repeat("a", 200)},
		"empty":         {},
	}
	for name, in := range cases {
		_, err := n.Normalize(in)
		var rej *RejectError
		if !errors.As(err, &rej) {
			t.Errorf("%s: expected RejectError, got %v", name, err)
		}
	}
	if _, err := n.Normalize(Input{Method: "GET", Path: "/a", Status: 99999}); err != nil {
		t.Errorf("an out-of-range status is treated as unknown, not fatal: %v", err)
	}
}

func TestBOLAIndicatorCarriesNoValues(t *testing.T) {
	n := newNorm(t, nil)
	ev, _ := n.Normalize(Input{Method: "GET", Path: "/users/2", Status: 200, Subject: "alice@example.com",
		BOLA: &BOLAVerdict{Violation: true, Rule: "/users/{id}", Param: "id", Claim: "sub"}})
	b, _ := json.Marshal(ev)
	if strings.Contains(string(b), "alice") || ev.Security.BOLA == nil || ev.Security.BOLA.Rule != "/users/{id}" {
		t.Fatalf("indicator wrong or leaking: %s", b)
	}
}

func TestNewRequiresIdentity(t *testing.T) {
	if _, err := New(Options{AgentID: "a"}); err == nil {
		t.Fatal("tenant is mandatory")
	}
	if _, err := New(Options{TenantID: "t"}); err == nil {
		t.Fatal("agent is mandatory")
	}
}

func TestConcurrentUse(t *testing.T) {
	n := newNorm(t, nil)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 200; j++ {
				if _, err := n.Normalize(Input{Method: "GET", Path: "/users/7?a=b", Subject: "7", Headers: map[string]string{"content-type": "x"}}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}
