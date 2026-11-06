package contract

import (
	"encoding/json"
	"strings"
	"testing"
)

func validEvent() Event {
	return Event{
		SchemaVersion: SchemaVersion, EventID: "123e4567-e89b-42d3-a456-426614174000", EventType: EventTypeHTTPTransaction,
		TenantID: "tenant-1", AgentID: "agent-1", ObservedAt: "2026-11-06T14:30:00.000Z",
		Direction: DirectionInbound, Mode: ModePassive,
		Service: Service{Name: "orders-api", Environment: "production"},
		Request: Request{Method: "GET", Host: "orders.internal", Route: "/api/orders/{id}",
			QueryKeys: []string{"limit", "page"}, Headers: map[string]string{"content-type": "application/json"}},
		Response: &Response{StatusCode: 200, ContentType: "application/json", BodySize: 512},
		Timing:   &Timing{DurationMS: 24},
		Identity: &Identity{PrincipalRef: "0123456789abcdef0123456789abcdef", KeyID: "k1"},
	}
}

// The serialised form is part of the contract: this golden string must only change
// together with a schema version decision.
const goldenV1 = `{"schema_version":"1.0","event_id":"123e4567-e89b-42d3-a456-426614174000","event_type":"http.transaction",` +
	`"tenant_id":"tenant-1","agent_id":"agent-1","observed_at":"2026-11-06T14:30:00.000Z","direction":"inbound",` +
	`"observation_mode":"passive","service":{"name":"orders-api","environment":"production"},` +
	`"request":{"method":"GET","host":"orders.internal","route":"/api/orders/{id}","query_keys":["limit","page"],` +
	`"headers":{"content-type":"application/json"},"body_size":0},` +
	`"response":{"status_code":200,"content_type":"application/json","body_size":512},"timing":{"duration_ms":24},` +
	`"identity":{"principal_ref":"0123456789abcdef0123456789abcdef","pseudonym_key_id":"k1"},` +
	`"security_metadata":{"sensitive_data_captured":false}}`

func TestSerialisationIsDeterministicAndGolden(t *testing.T) {
	e := validEvent()
	a, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(e)
	if string(a) != string(b) {
		t.Fatal("serialisation is not deterministic")
	}
	if string(a) != goldenV1 {
		t.Fatalf("contract drifted from golden v1:\n got %s\nwant %s", a, goldenV1)
	}
	var back Event
	if err := json.Unmarshal(a, &back); err != nil {
		t.Fatal(err)
	}
	if err := back.Validate(); err != nil {
		t.Fatalf("round trip invalid: %v", err)
	}
}

func TestForwardCompatibility(t *testing.T) {
	// A newer minor version with an unknown field must still be understood.
	doc := strings.Replace(goldenV1, `"schema_version":"1.0"`, `"schema_version":"1.7","future_field":{"x":1}`, 1)
	var e Event
	if err := json.Unmarshal([]byte(doc), &e); err != nil {
		t.Fatalf("unknown fields must be ignored: %v", err)
	}
	if err := e.Validate(); err != nil {
		t.Fatalf("minor bump rejected: %v", err)
	}
	e.SchemaVersion = "2.0"
	if err := e.Validate(); err == nil {
		t.Fatal("a different major must be rejected")
	}
}

func TestValidateRejects(t *testing.T) {
	cases := map[string]func(*Event){
		"bad version":      func(e *Event) { e.SchemaVersion = "one" },
		"uppercase uuid":   func(e *Event) { e.EventID = strings.ToUpper(e.EventID) },
		"event type":       func(e *Event) { e.EventType = "http.request" },
		"no tenant":        func(e *Event) { e.TenantID = "" },
		"tenant chars":     func(e *Event) { e.TenantID = "a b" },
		"no agent":         func(e *Event) { e.AgentID = "" },
		"timestamp":        func(e *Event) { e.ObservedAt = "yesterday" },
		"direction":        func(e *Event) { e.Direction = "sideways" },
		"mode":             func(e *Event) { e.Mode = "enforcing" },
		"lowercase method": func(e *Event) { e.Request.Method = "get" },
		"query in route":   func(e *Event) { e.Request.Route = "/a?token=1" },
		"relative route":   func(e *Event) { e.Request.Route = "a/b" },
		"route spaces":     func(e *Event) { e.Request.Route = "/a b" },
		"route too long":   func(e *Event) { e.Request.Route = "/" + strings.Repeat("a", MaxRouteLen) },
		"negative body":    func(e *Event) { e.Request.BodySize = -1 },
		"status range":     func(e *Event) { e.Response.StatusCode = 99 },
		"authorization":    func(e *Event) { e.Request.Headers["authorization"] = "x" },
		"cookie":           func(e *Event) { e.Request.Headers["cookie"] = "x" },
		"uppercase header": func(e *Event) { e.Request.Headers["Content-Type"] = "x" },
		"too many keys":    func(e *Event) { e.Request.QueryKeys = make([]string, MaxQueryKeys+1) },
		"principal ref":    func(e *Event) { e.Identity.PrincipalRef = "user@example.com" },
		"bad object ref":   func(e *Event) { e.Request.ObjectRefs = []ObjectRef{{Segment: 2, Ref: "short"}} },
		"negative timing":  func(e *Event) { e.Timing.DurationMS = -3 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			e := validEvent()
			mutate(&e)
			if err := e.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	ok := validEvent()
	if err := ok.Validate(); err != nil {
		t.Fatalf("baseline must be valid: %v", err)
	}
}

func TestBatchValidation(t *testing.T) {
	e := validEvent()
	b := Batch{SchemaVersion: SchemaVersion, BatchID: NewID(), TenantID: "tenant-1", AgentID: "agent-1", SentAt: "2026-11-06T14:30:01.000Z", Events: []Event{e}}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	b.Events[0].TenantID = "tenant-2"
	if err := b.Validate(); err == nil {
		t.Fatal("events of another tenant must not be accepted in a batch")
	}
	empty := Batch{SchemaVersion: SchemaVersion, BatchID: NewID(), TenantID: "t", AgentID: "a"}
	if empty.Validate() == nil {
		t.Fatal("empty batch must be rejected")
	}
}

func TestNewIDIsUniqueV4(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := NewID()
		if !uuidPattern.MatchString(id) || id[14] != '4' {
			t.Fatalf("not a v4 uuid: %s", id)
		}
		if seen[id] {
			t.Fatal("duplicate id")
		}
		seen[id] = true
	}
}
