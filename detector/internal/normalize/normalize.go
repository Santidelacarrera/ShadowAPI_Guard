// Package normalize turns a raw observation into a contract.Event. It is the privacy
// boundary of the agent: everything that reaches the transport has passed through here,
// so raw paths, query values, credentials and bodies cannot leak by omission downstream.
package normalize

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/redact"
)

// Input is a raw observation as produced by any capture source. It deliberately has no
// dependency on the SaaS or on the transport.
type Input struct {
	Ts          float64 // unix seconds; 0 when the source has no clock
	Method      string
	Path        string // raw request target, may include the query string
	Host        string
	Status      int // 0 when the source only saw the request
	ReqBody     string
	RespBody    string
	Headers     map[string]string // request headers, lower-case names, as seen by the source
	ContentType string            // response content type
	RequestID   string
	TraceID     string
	DurationMS  float64
	Source      string
	// Subject is the authenticated identity value resolved locally (never transmitted as is).
	Subject string
	BOLA    *BOLAVerdict
}

// BOLAVerdict is the value-free outcome of the local BOLA heuristic.
type BOLAVerdict struct {
	Violation bool
	Rule      string
	Param     string
	Claim     string
	Learned   bool
}

// Options configures the normalizer. Zero values are safe: bodies off, no identity refs.
type Options struct {
	TenantID    string
	AgentID     string
	ServiceName string
	Environment string
	Direction   string
	Mode        string

	HeaderAllowlist []string // lower-case; forbidden headers are filtered even if listed
	CaptureBodies   bool
	MaxBodyBytes    int
	MaxPathBytes    int
	ObjectRefs      bool

	Pseudo *Pseudonymizer
	Now    func() time.Time
	NewID  func() string
}

// Rejection reasons (also metric label values).
const (
	ReasonInvalidMethod = "invalid_method"
	ReasonInvalidPath   = "invalid_path"
	ReasonPathTooLong   = "path_too_long"
	ReasonInvalidEvent  = "invalid_event"
)

// RejectError is returned for observations that cannot become a valid event.
type RejectError struct{ Reason string }

func (e *RejectError) Error() string { return "observation rejected: " + e.Reason }

// Normalizer is stateless after construction and safe for concurrent use.
type Normalizer struct {
	o       Options
	allowed []string
}

// New validates the options and returns a Normalizer.
func New(o Options) (*Normalizer, error) {
	if !contract.IsValidID(o.TenantID) || !contract.IsValidID(o.AgentID) {
		return nil, fmt.Errorf("normalize: tenant and agent identifiers are required and must be well-formed")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.NewID == nil {
		o.NewID = contract.NewID
	}
	if o.Direction == "" {
		o.Direction = contract.DirectionUnknown
	}
	if o.Mode == "" {
		o.Mode = contract.ModePassive
	}
	if o.MaxPathBytes <= 0 {
		o.MaxPathBytes = contract.MaxRouteLen
	}
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = 8192
	}
	n := &Normalizer{o: o}
	for _, h := range o.HeaderAllowlist {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || contract.ForbiddenHeaders[h] {
			continue
		}
		n.allowed = append(n.allowed, h)
	}
	return n, nil
}

// Normalize builds a valid event or a *RejectError.
func (n *Normalizer) Normalize(in Input) (*contract.Event, error) {
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if len(method) < 3 || len(method) > 10 || strings.Trim(method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return nil, &RejectError{ReasonInvalidMethod}
	}
	if len(in.Path) > n.o.MaxPathBytes {
		return nil, &RejectError{ReasonPathTooLong}
	}
	route, rawSegs, query, ok := splitTarget(in.Path)
	if !ok {
		return nil, &RejectError{ReasonInvalidPath}
	}
	keys, credsInQuery := queryKeys(query)

	ev := &contract.Event{
		SchemaVersion: contract.SchemaVersion,
		EventID:       n.o.NewID(),
		EventType:     contract.EventTypeHTTPTransaction,
		TenantID:      n.o.TenantID,
		AgentID:       n.o.AgentID,
		ObservedAt:    contract.FormatTime(n.observedAt(in.Ts)),
		RequestID:     sanitizeCorrelation(in.RequestID),
		TraceID:       sanitizeCorrelation(in.TraceID),
		Direction:     n.o.Direction,
		Source:        sanitizeLabel(in.Source),
		Mode:          n.o.Mode,
		Service:       contract.Service{Name: n.o.ServiceName, Environment: n.o.Environment},
		Request: contract.Request{
			Method:    method,
			Host:      sanitizeHost(in.Host),
			Route:     route,
			QueryKeys: keys,
			Headers:   n.headers(in.Headers),
			BodySize:  len(in.ReqBody),
		},
		Security: contract.Security{CredentialsInQuery: credsInQuery},
	}
	if n.o.Pseudo != nil && n.o.ObjectRefs {
		ev.Request.ObjectRefs = n.objectRefs(rawSegs)
	}
	if in.Status >= 100 && in.Status <= 599 {
		ev.Response = &contract.Response{
			StatusCode:  in.Status,
			ContentType: truncate(stripControl(in.ContentType), contract.MaxHeaderValue),
			BodySize:    len(in.RespBody),
		}
	}
	if in.DurationMS > 0 {
		ev.Timing = &contract.Timing{DurationMS: in.DurationMS}
	}
	if n.o.Pseudo != nil && in.Subject != "" {
		ev.Identity = &contract.Identity{PrincipalRef: n.o.Pseudo.Ref("principal", in.Subject), KeyID: n.o.Pseudo.KeyID()}
	}
	if b := in.BOLA; b != nil && b.Violation {
		ev.Security.BOLA = &contract.BOLAIndicator{Violation: true, Rule: b.Rule, Param: b.Param, Claim: b.Claim, Learned: b.Learned}
	}
	if n.o.CaptureBodies {
		n.attachBodies(ev, in)
	}
	if err := ev.Validate(); err != nil {
		return nil, &RejectError{ReasonInvalidEvent}
	}
	return ev, nil
}

func (n *Normalizer) attachBodies(ev *contract.Event, in Input) {
	counts := redact.Counts{}
	if in.ReqBody != "" {
		s, c, trunc := redact.Body(in.ReqBody, n.o.MaxBodyBytes)
		ev.Request.BodySample, ev.Request.BodyTruncated = s, trunc
		merge(counts, c)
	}
	if ev.Response != nil && in.RespBody != "" {
		s, c, trunc := redact.Body(in.RespBody, n.o.MaxBodyBytes)
		ev.Response.BodySample, ev.Response.BodyTruncated = s, trunc
		merge(counts, c)
	}
	if ev.Request.BodySample != "" || (ev.Response != nil && ev.Response.BodySample != "") {
		ev.Security.SensitiveDataCaptured = true
		if len(counts) > 0 {
			ev.Security.Redactions = counts
		}
	}
}

func merge(dst, src redact.Counts) {
	for k, v := range src {
		dst[k] += v
	}
}

func (n *Normalizer) observedAt(ts float64) time.Time {
	now := n.o.Now()
	if ts <= 0 {
		return now
	}
	sec := int64(ts)
	t := time.Unix(sec, int64((ts-float64(sec))*1e9))
	if t.Before(now.Add(-7*24*time.Hour)) || t.After(now.Add(5*time.Minute)) {
		return now // a skewed or bogus source clock must not poison time-based correlation
	}
	return t
}

func (n *Normalizer) headers(in map[string]string) map[string]string {
	if len(in) == 0 || len(n.allowed) == 0 {
		return nil
	}
	var out map[string]string
	for _, h := range n.allowed {
		v, ok := in[h]
		if !ok {
			continue
		}
		v = truncate(stripControl(strings.TrimSpace(v)), contract.MaxHeaderValue)
		if v == "" {
			continue
		}
		if _, c := redact.Text(v); len(c) > 0 {
			continue // an allow-listed header carrying a secret is dropped, not forwarded
		}
		if out == nil {
			out = map[string]string{}
		}
		out[h] = v
	}
	return out
}

func (n *Normalizer) objectRefs(segs []rawSegment) []contract.ObjectRef {
	var refs []contract.ObjectRef
	for _, s := range segs {
		if len(refs) >= contract.MaxObjectRefs {
			break
		}
		refs = append(refs, contract.ObjectRef{Segment: s.index, Ref: n.o.Pseudo.Ref("object", s.value)})
	}
	return refs
}

type rawSegment struct {
	index int
	value string
}

// Route returns the templated route of a raw request target (no query), or false if the target is malformed.
// It is the same templating applied to events, so decisions and events agree on route names.
func Route(target string) (string, bool) {
	route, _, _, ok := splitTarget(target)
	return route, ok
}

// splitTarget separates the path from the query, templates dynamic segments and returns
// the original values of the segments it replaced (for keyed references only).
func splitTarget(target string) (route string, dynamic []rawSegment, query string, ok bool) {
	if !strings.HasPrefix(target, "/") {
		return "", nil, "", false
	}
	for i := 0; i < len(target); i++ {
		if c := target[i]; c < 0x21 || c == 0x7f {
			return "", nil, "", false
		}
	}
	if i := strings.IndexByte(target, '#'); i >= 0 {
		target = target[:i]
	}
	path := target
	if i := strings.IndexByte(target, '?'); i >= 0 {
		path, query = target[:i], target[i+1:]
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if isDynamic(s) {
			dynamic = append(dynamic, rawSegment{index: i, value: s})
			segs[i] = "{id}"
		}
	}
	route = strings.Join(segs, "/")
	if len(route) > 1 {
		route = strings.TrimRight(route, "/")
	}
	if route == "" {
		route = "/"
	}
	return route, dynamic, query, true
}

// isDynamic extends the shared templating rules (numeric ids, UUIDs, 24-hex object ids;
// see reconstructor/src/lib.rs and control-plane/app/paths.py) with segments that are
// likely to identify a person or carry a credential: e-mail addresses and long opaque
// alphanumeric tokens. The placeholder stays "{id}" so the control plane's matching
// against OpenAPI templates keeps working.
func isDynamic(seg string) bool {
	if seg == "" {
		return false
	}
	if strings.ContainsAny(seg, "@") || strings.Contains(strings.ToLower(seg), "%40") {
		return true
	}
	digits := strings.TrimPrefix(seg, "-")
	if digits != "" && allIn(digits, isDigit) {
		return true
	}
	if len(seg) == 24 && allIn(seg, isHex) {
		return true
	}
	if len(seg) == 36 && strings.Count(seg, "-") == 4 && allIn(seg, func(c byte) bool { return c == '-' || isHex(c) }) {
		return true
	}
	if len(seg) >= 20 && allIn(seg, func(c byte) bool { return isDigit(c) || isAlpha(c) }) &&
		strings.IndexFunc(seg, func(r rune) bool { return r >= '0' && r <= '9' }) >= 0 &&
		strings.IndexFunc(seg, func(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') }) >= 0 {
		return true
	}
	return false
}

func allIn(s string, f func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if !f(s[i]) {
			return false
		}
	}
	return true
}
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isHex(c byte) bool   { return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') }

// queryKeys returns parameter names only. Values are discarded before anything else
// happens to the string.
func queryKeys(q string) (keys []string, credentials bool) {
	if q == "" {
		return nil, false
	}
	seen := map[string]struct{}{}
	for _, part := range strings.Split(q, "&") {
		name, _, _ := strings.Cut(part, "=")
		if dec, err := url.QueryUnescape(name); err == nil {
			name = dec
		}
		if name == "" || len(name) > contract.MaxQueryKeyLen || strings.ContainsAny(name, "@ \t\r\n\x00") {
			continue // a "key" that looks like data (e.g. ?john@example.com) is not a parameter name
		}
		if redact.IsSensitiveKey(name) {
			credentials = true
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		keys = append(keys, name)
	}
	sort.Strings(keys)
	if len(keys) > contract.MaxQueryKeys {
		keys = keys[:contract.MaxQueryKeys]
	}
	return keys, credentials
}

func sanitizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" || len(h) > 255 || strings.ContainsAny(h, " /@?#\\\x00\r\n\t") {
		return ""
	}
	return h
}

func sanitizeCorrelation(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 128 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(isDigit(c) || isAlpha(c) || c == '.' || c == '_' || c == ':' || c == '-') {
			return ""
		}
	}
	return s
}

func sanitizeLabel(s string) string {
	if len(s) > 32 || s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if !(isDigit(s[i]) || isAlpha(s[i]) || s[i] == '_' || s[i] == '-' || s[i] == '.') {
			return ""
		}
	}
	return s
}

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
