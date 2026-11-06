// Package contract defines the versioned wire contract between the ShadowAPI agent
// and the central SaaS. It depends on nothing else in the agent and knows nothing
// about the SaaS implementation: both sides integrate only through these types.
//
// Compatibility rules (see docs/event-contract-v1.md):
//   - SchemaVersion is "<major>.<minor>". Receivers accept any minor of a major
//     they know and must ignore unknown fields.
//   - Within a major, fields are only ever added (as optional) never removed or retyped.
package contract

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	// SchemaVersion is the version this agent emits.
	SchemaVersion = "1.0"
	// MajorVersion is the only major this package can validate.
	MajorVersion = 1

	EventTypeHTTPTransaction = "http.transaction"

	DirectionInbound  = "inbound"
	DirectionOutbound = "outbound"
	DirectionUnknown  = "unknown"

	// ModePassive: mirrored/observed traffic; the agent cannot block anything.
	ModePassive = "passive"
	// ModeProxy: traffic crosses the inspection component. Neither mode implies enforcement.
	ModeProxy = "proxy"

	MaxQueryKeys     = 64
	MaxQueryKeyLen   = 128
	MaxRouteLen      = 2048
	MaxHeaderValue   = 256
	MaxHeaders       = 32
	MaxObjectRefs    = 16
	MaxBodySampleLen = 64 * 1024
)

// Event is one observed HTTP transaction. Request and response are merged when the
// source knows both; a source that sees only the request (eBPF) leaves Response nil.
type Event struct {
	SchemaVersion string `json:"schema_version"`
	EventID       string `json:"event_id"`
	EventType     string `json:"event_type"`
	TenantID      string `json:"tenant_id"`
	AgentID       string `json:"agent_id"`
	ObservedAt    string `json:"observed_at"` // RFC 3339, UTC, millisecond precision
	RequestID     string `json:"request_id,omitempty"`
	TraceID       string `json:"trace_id,omitempty"`
	Direction     string `json:"direction"`
	Source        string `json:"source,omitempty"` // capture mechanism: ebpf, gateway...
	Mode          string `json:"observation_mode"`

	Service  Service   `json:"service"`
	Request  Request   `json:"request"`
	Response *Response `json:"response,omitempty"`
	Timing   *Timing   `json:"timing,omitempty"`
	Identity *Identity `json:"identity,omitempty"`
	Security Security  `json:"security_metadata"`
}

type Service struct {
	Name        string `json:"name,omitempty"`
	Environment string `json:"environment,omitempty"`
}

type Request struct {
	Method string `json:"method"`
	Host   string `json:"host,omitempty"`
	// Route is the templated path: dynamic segments are replaced by {id}; the query is never included.
	Route string `json:"route"`
	// QueryKeys are parameter NAMES only, sorted and de-duplicated. Values are never transmitted.
	QueryKeys []string `json:"query_keys,omitempty"`
	// Headers holds only allow-listed headers (lower-case names).
	Headers map[string]string `json:"headers,omitempty"`
	// BodySize is the number of body bytes the agent observed (a lower bound for truncating sources).
	BodySize      int  `json:"body_size"`
	BodyTruncated bool `json:"body_truncated,omitempty"`
	// ObjectRefs are keyed pseudonyms of the dynamic path segments, in path order.
	ObjectRefs []ObjectRef `json:"object_refs,omitempty"`
	// BodySample is present only when body capture is explicitly enabled; it is redacted.
	BodySample string `json:"body_sample,omitempty"`
}

// ObjectRef is a pseudonymous reference to a path object identifier.
type ObjectRef struct {
	Segment int    `json:"segment"` // zero-based index of the path segment
	Ref     string `json:"ref"`
}

type Response struct {
	StatusCode    int    `json:"status_code"`
	ContentType   string `json:"content_type,omitempty"`
	BodySize      int    `json:"body_size"`
	BodyTruncated bool   `json:"body_truncated,omitempty"`
	BodySample    string `json:"body_sample,omitempty"`
}

type Timing struct {
	DurationMS float64 `json:"duration_ms"`
}

// Identity carries keyed pseudonyms. PrincipalRef is pseudonymisation, NOT anonymisation:
// whoever holds the tenant key can recompute it for a known identifier.
type Identity struct {
	PrincipalRef string `json:"principal_ref"`
	KeyID        string `json:"pseudonym_key_id"`
}

// Security describes what the agent did to the data and what it detected locally.
// Detections are indications from local heuristics, not confirmed vulnerabilities.
type Security struct {
	SensitiveDataCaptured bool           `json:"sensitive_data_captured"`
	CredentialsInQuery    bool           `json:"credentials_in_query,omitempty"`
	Redactions            map[string]int `json:"redactions,omitempty"`
	BOLA                  *BOLAIndicator `json:"bola,omitempty"`
}

// BOLAIndicator is a local BOLA/IDOR indication. It names the violated rule but never
// contains the identity or object values involved.
type BOLAIndicator struct {
	Violation bool   `json:"violation"`
	Rule      string `json:"rule,omitempty"`  // route template of the rule
	Param     string `json:"param,omitempty"` // path parameter bound by the rule
	Claim     string `json:"claim,omitempty"` // identity claim it was compared with
	Learned   bool   `json:"learned,omitempty"`
}

// Batch is the unit of transmission. BatchID doubles as the idempotency key.
type Batch struct {
	SchemaVersion string  `json:"schema_version"`
	BatchID       string  `json:"batch_id"`
	TenantID      string  `json:"tenant_id"`
	AgentID       string  `json:"agent_id"`
	SentAt        string  `json:"sent_at"`
	Events        []Event `json:"events"`
}

// RawBatch is Batch with pre-serialised events, used on the send path to avoid
// marshalling every event twice.
type RawBatch struct {
	SchemaVersion string            `json:"schema_version"`
	BatchID       string            `json:"batch_id"`
	TenantID      string            `json:"tenant_id"`
	AgentID       string            `json:"agent_id"`
	SentAt        string            `json:"sent_at"`
	Events        []json.RawMessage `json:"events"`
}

var (
	idPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	uuidPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	methodPattern  = regexp.MustCompile(`^[A-Z]{3,10}$`)
	headerName     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	correlationID  = regexp.MustCompile(`^[A-Za-z0-9._:\-]{1,128}$`)
	refPattern     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hostPattern    = regexp.MustCompile(`^[A-Za-z0-9._:\-\[\]]{1,255}$`)
	versionPattern = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})$`)
)

// ForbiddenHeaders must never appear in an event, whatever the configuration says.
var ForbiddenHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true,
	"x-api-key": true, "x-auth-token": true, "x-csrf-token": true, "x-xsrf-token": true,
	"x-amz-security-token": true, "x-forwarded-authorization": true,
}

// IsValidID reports whether s is acceptable as tenant/agent/service identifier.
func IsValidID(s string) bool { return idPattern.MatchString(s) }

// NewID returns a random RFC 4122 version-4 UUID.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("contract: system random source unavailable: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// FormatTime renders t in the contract's canonical timestamp format.
func FormatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// CheckVersion accepts any minor version of a supported major.
func CheckVersion(v string) error {
	m := versionPattern.FindStringSubmatch(v)
	if m == nil {
		return fmt.Errorf("schema_version %q is not <major>.<minor>", v)
	}
	if m[1] != fmt.Sprint(MajorVersion) {
		return fmt.Errorf("unsupported schema major version %q (supported: %d)", m[1], MajorVersion)
	}
	return nil
}

// Validate checks every invariant of the contract and returns all violations.
func (e *Event) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if err := CheckVersion(e.SchemaVersion); err != nil {
		bad("%v", err)
	}
	if !uuidPattern.MatchString(e.EventID) {
		bad("event_id must be a lower-case UUID")
	}
	if e.EventType != EventTypeHTTPTransaction {
		bad("unknown event_type %q", e.EventType)
	}
	if !idPattern.MatchString(e.TenantID) {
		bad("tenant_id missing or malformed")
	}
	if !idPattern.MatchString(e.AgentID) {
		bad("agent_id missing or malformed")
	}
	if _, err := time.Parse(time.RFC3339Nano, e.ObservedAt); err != nil {
		bad("observed_at is not RFC 3339")
	}
	if e.RequestID != "" && !correlationID.MatchString(e.RequestID) {
		bad("request_id malformed")
	}
	if e.TraceID != "" && !correlationID.MatchString(e.TraceID) {
		bad("trace_id malformed")
	}
	switch e.Direction {
	case DirectionInbound, DirectionOutbound, DirectionUnknown:
	default:
		bad("direction %q not allowed", e.Direction)
	}
	switch e.Mode {
	case ModePassive, ModeProxy:
	default:
		bad("observation_mode %q not allowed", e.Mode)
	}
	if e.Service.Name != "" && !idPattern.MatchString(e.Service.Name) {
		bad("service.name malformed")
	}
	if e.Service.Environment != "" && !idPattern.MatchString(e.Service.Environment) {
		bad("service.environment malformed")
	}
	e.validateRequest(bad)
	if r := e.Response; r != nil {
		if r.StatusCode < 100 || r.StatusCode > 599 {
			bad("response.status_code out of range")
		}
		if r.BodySize < 0 {
			bad("response.body_size negative")
		}
		if len(r.BodySample) > MaxBodySampleLen {
			bad("response.body_sample too large")
		}
		if len(r.ContentType) > MaxHeaderValue {
			bad("response.content_type too long")
		}
	}
	if t := e.Timing; t != nil && (t.DurationMS < 0 || t.DurationMS != t.DurationMS) {
		bad("timing.duration_ms invalid")
	}
	if i := e.Identity; i != nil {
		if !refPattern.MatchString(i.PrincipalRef) {
			bad("identity.principal_ref malformed")
		}
		if !idPattern.MatchString(i.KeyID) {
			bad("identity.pseudonym_key_id malformed")
		}
	}
	return errors.Join(errs...)
}

func (e *Event) validateRequest(bad func(string, ...any)) {
	r := &e.Request
	if !methodPattern.MatchString(r.Method) {
		bad("request.method malformed")
	}
	if r.Host != "" && !hostPattern.MatchString(r.Host) {
		bad("request.host malformed")
	}
	if !strings.HasPrefix(r.Route, "/") || len(r.Route) > MaxRouteLen || strings.ContainsAny(r.Route, "?#\r\n\x00 ") {
		bad("request.route must be an absolute path without query, fragment or whitespace")
	}
	if r.BodySize < 0 {
		bad("request.body_size negative")
	}
	if len(r.BodySample) > MaxBodySampleLen {
		bad("request.body_sample too large")
	}
	if len(r.QueryKeys) > MaxQueryKeys {
		bad("too many query_keys")
	}
	for _, k := range r.QueryKeys {
		if k == "" || len(k) > MaxQueryKeyLen {
			bad("query key empty or too long")
			break
		}
	}
	if len(r.Headers) > MaxHeaders {
		bad("too many headers")
	}
	for k, v := range r.Headers {
		if !headerName.MatchString(k) {
			bad("header name %q malformed", k)
		}
		if ForbiddenHeaders[k] {
			bad("header %q is forbidden in events", k)
		}
		if len(v) > MaxHeaderValue {
			bad("header %q value too long", k)
		}
	}
	if len(r.ObjectRefs) > MaxObjectRefs {
		bad("too many object_refs")
	}
	for _, o := range r.ObjectRefs {
		if o.Segment < 0 || !refPattern.MatchString(o.Ref) {
			bad("object_ref malformed")
			break
		}
	}
}

// Validate checks batch-level invariants and each event, and that every event belongs
// to the batch's tenant and agent (no cross-tenant mixing).
func (b *Batch) Validate() error {
	var errs []error
	if err := CheckVersion(b.SchemaVersion); err != nil {
		errs = append(errs, err)
	}
	if !uuidPattern.MatchString(b.BatchID) {
		errs = append(errs, errors.New("batch_id must be a lower-case UUID"))
	}
	if !idPattern.MatchString(b.TenantID) || !idPattern.MatchString(b.AgentID) {
		errs = append(errs, errors.New("batch tenant_id/agent_id malformed"))
	}
	if len(b.Events) == 0 {
		errs = append(errs, errors.New("batch has no events"))
	}
	for i := range b.Events {
		ev := &b.Events[i]
		if err := ev.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("event %d: %w", i, err))
		}
		if ev.TenantID != b.TenantID || ev.AgentID != b.AgentID {
			errs = append(errs, fmt.Errorf("event %d: tenant/agent differ from batch", i))
		}
	}
	return errors.Join(errs...)
}
