// Package policy receives mitigation policies from the SaaS, verifies them and answers
// "what should happen to this request?" for an enforcement point.
//
// What this package does NOT do: block traffic. It only decides. A decision is advice until an
// inline component acts on it: the agent's own reverse proxy (internal/enforce, AGENT_PROXY_*) or
// an external gateway that calls /decide. The acknowledgement sent back to the SaaS therefore
// says `enforced=false` unless the operator declared an inline path (AGENT_ENFORCEMENT with
// AGENT_MODE=proxy). Nothing here lets the SaaS believe a request was blocked when it was only
// observed.
//
// Security properties: every policy is HMAC-SHA256-signed with a key derived for this tenant and
// agent (checked in constant time); versions only increase per policy id (a replayed older
// version is ignored); not_before/expires_at are enforced locally; revocation tombstones remove
// policies; unknown kinds are rejected, never guessed.
package policy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Kinds understood by this agent.
const (
	KindBlockRoute     = "block_route"
	KindBlockPrincipal = "block_principal"
	KindRateLimit      = "rate_limit"
	KindMaskField      = "mask_field"

	ModeMonitor = "monitor"
	ModeEnforce = "enforce"
)

// Decision actions.
const (
	ActionAllow     = "allow"
	ActionMonitor   = "monitor" // a policy matched but is advisory (monitor mode or no enforcement path)
	ActionBlock     = "block"
	ActionRateLimit = "rate_limit"
)

// Signed is one policy as delivered by the SaaS. Spec is the exact JSON text that was signed.
type Signed struct {
	PolicyID  string `json:"policy_id"`
	Version   int    `json:"version"`
	Kind      string `json:"kind"`
	Mode      string `json:"mode"`
	Spec      string `json:"spec"`
	NotBefore string `json:"not_before"`
	ExpiresAt string `json:"expires_at"`
	Signature string `json:"signature"`
}

// Ref names a revoked policy version.
type Ref struct {
	PolicyID string `json:"policy_id"`
	Version  int    `json:"version"`
}

// Envelope is the response of GET /v1/agent/policies.
type Envelope struct {
	TenantID    string   `json:"tenant_id"`
	AgentID     string   `json:"agent_id"`
	GeneratedAt string   `json:"generated_at"`
	Revision    string   `json:"revision"`
	Policies    []Signed `json:"policies"`
	Revoked     []Ref    `json:"revoked"`
}

// Spec is the union of the fields of all kinds.
type Spec struct {
	Method         string   `json:"method"`
	Route          string   `json:"route"`
	PrincipalRef   string   `json:"principal_ref"`
	LimitPerMinute int      `json:"limit_per_minute"`
	Direction      string   `json:"direction"`
	Fields         []string `json:"fields"`
}

// Ack is reported back to the SaaS.
type Ack struct {
	PolicyID string `json:"policy_id"`
	Version  int    `json:"version"`
	State    string `json:"state"` // applied | rejected | unsupported
	Enforced bool   `json:"enforced"`
	Detail   string `json:"detail,omitempty"`
}

// Decision is the answer to a request.
type Decision struct {
	Action   string `json:"action"`
	PolicyID string `json:"policy_id,omitempty"`
	Version  int    `json:"version,omitempty"`
	Kind     string `json:"kind,omitempty"`
	// Enforced is true only when this agent is configured as an inline enforcement point.
	Enforced bool   `json:"enforced"`
	Reason   string `json:"reason,omitempty"`
}

type active struct {
	Signed
	spec      Spec
	notBefore time.Time
	expires   time.Time
	segments  []string
}

// Options configures a Store.
type Options struct {
	TenantID    string
	AgentID     string
	Key         []byte // the per-agent signing key delivered at enrolment
	Enforcement bool   // true only if an inline component acts on decisions
	Now         func() time.Time
}

// Store holds the verified policies. Safe for concurrent use.
type Store struct {
	o Options

	mu      sync.RWMutex
	live    map[string]*active // policy id -> highest verified, currently valid version
	highest map[string]int     // highest version ever accepted per policy id (anti-rollback)
	revoked map[string]int
	buckets map[string]*bucket
}

type bucket struct {
	windowStart time.Time
	count       int
}

const maxBuckets = 10000

var (
	// ErrScope is returned when an envelope is addressed to another tenant or agent.
	ErrScope = errors.New("policy: envelope is not addressed to this tenant/agent")
	// ErrSignature is returned for a policy whose signature does not verify.
	ErrSignature = errors.New("policy: invalid signature")
)

// NewStore validates options.
func NewStore(o Options) (*Store, error) {
	if o.TenantID == "" || o.AgentID == "" {
		return nil, errors.New("policy: tenant and agent are required")
	}
	if len(o.Key) < 32 {
		return nil, errors.New("policy: signing key shorter than 32 bytes")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Store{o: o, live: map[string]*active{}, highest: map[string]int{}, revoked: map[string]int{}, buckets: map[string]*bucket{}}, nil
}

// Sign computes the signature the SaaS attaches (exposed for tests and tooling). The message layout
// is part of the contract with the control plane (control-plane/app/saas/policies.py: sign).
func Sign(key []byte, tenant, agent string, p Signed) string {
	msg := strings.Join([]string{tenant, agent, p.PolicyID, fmt.Sprint(p.Version), p.Kind, p.Mode, p.Spec, p.NotBefore, p.ExpiresAt}, "\x1f")
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

func (s *Store) verify(p Signed) bool {
	want := Sign(s.o.Key, s.o.TenantID, s.o.AgentID, p)
	return hmac.Equal([]byte(want), []byte(p.Signature))
}

func parseTime(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, errors.New("empty time")
	}
	return time.Parse(time.RFC3339Nano, v)
}

// Apply installs the envelope and returns one Ack per policy that changed state. A policy that
// is absent from the envelope (expired or withdrawn on the server) is removed.
func (s *Store) Apply(env Envelope) ([]Ack, error) {
	if env.TenantID != s.o.TenantID || env.AgentID != s.o.AgentID {
		return nil, ErrScope
	}
	now := s.o.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var acks []Ack
	for _, r := range env.Revoked {
		if r.Version > s.revoked[r.PolicyID] {
			s.revoked[r.PolicyID] = r.Version
		}
		if cur, ok := s.live[r.PolicyID]; ok && cur.Version <= r.Version {
			delete(s.live, r.PolicyID)
		}
	}
	seen := map[string]bool{}
	for _, p := range env.Policies {
		seen[p.PolicyID] = true
		if !s.verify(p) {
			acks = append(acks, Ack{PolicyID: p.PolicyID, Version: p.Version, State: "rejected", Detail: "invalid signature"})
			continue
		}
		if p.Version <= s.revoked[p.PolicyID] {
			continue // revoked at this version or later
		}
		if cur, ok := s.live[p.PolicyID]; ok && cur.Version == p.Version {
			continue // already applied
		}
		if p.Version < s.highest[p.PolicyID] {
			acks = append(acks, Ack{PolicyID: p.PolicyID, Version: p.Version, State: "rejected", Detail: "older than an accepted version (replay)"})
			continue
		}
		a, ack := s.build(p, now)
		if a == nil {
			if ack.State != "" {
				acks = append(acks, ack)
			}
			continue
		}
		s.live[p.PolicyID] = a
		s.highest[p.PolicyID] = p.Version
		acks = append(acks, ack)
	}
	for id, cur := range s.live { // withdrawn / expired server side, or expired locally
		if !seen[id] || now.After(cur.expires) {
			delete(s.live, id)
		}
	}
	return acks, nil
}

func (s *Store) build(p Signed, now time.Time) (*active, Ack) {
	ack := Ack{PolicyID: p.PolicyID, Version: p.Version}
	nb, err1 := parseTime(p.NotBefore)
	ex, err2 := parseTime(p.ExpiresAt)
	if err1 != nil || err2 != nil {
		ack.State, ack.Detail = "rejected", "malformed validity window"
		return nil, ack
	}
	if now.After(ex) {
		return nil, Ack{} // expired: nothing to report
	}
	if now.Before(nb.Add(-time.Minute)) {
		return nil, Ack{} // not yet valid (allow a minute of clock skew)
	}
	var sp Spec
	if err := json.Unmarshal([]byte(p.Spec), &sp); err != nil {
		ack.State, ack.Detail = "rejected", "malformed spec"
		return nil, ack
	}
	switch p.Kind {
	case KindBlockRoute, KindBlockPrincipal, KindRateLimit:
	case KindMaskField:
		if !s.o.Enforcement { // only the inline proxy can rewrite a response
			ack.State, ack.Detail = "unsupported", "masking needs the inline enforcement proxy (AGENT_ENFORCEMENT with AGENT_PROXY_*); this agent only observes"
			return nil, ack
		}
		if p.Mode == ModeEnforce && len(sp.Fields) == 0 {
			ack.State, ack.Detail = "rejected", "mask_field without fields"
			return nil, ack
		}
	default:
		ack.State, ack.Detail = "unsupported", "unknown policy kind"
		return nil, ack
	}
	if p.Mode != ModeMonitor && p.Mode != ModeEnforce {
		ack.State, ack.Detail = "rejected", "unknown mode"
		return nil, ack
	}
	if p.Kind == KindRateLimit && sp.LimitPerMinute < 1 {
		ack.State, ack.Detail = "rejected", "invalid rate limit"
		return nil, ack
	}
	a := &active{Signed: p, spec: sp, notBefore: nb, expires: ex}
	if sp.Route != "" {
		a.segments = strings.Split(strings.Trim(sp.Route, "/"), "/")
	}
	ack.State = "applied"
	ack.Enforced = s.o.Enforcement && p.Mode == ModeEnforce
	if !ack.Enforced {
		ack.Detail = "advisory only: no inline enforcement path configured"
	}
	return a, ack
}

func routeMatches(spec []string, route string) bool {
	if spec == nil {
		return true
	}
	got := strings.Split(strings.Trim(route, "/"), "/")
	if len(got) != len(spec) {
		return false
	}
	for i, seg := range spec {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			continue
		}
		if seg != got[i] {
			return false
		}
	}
	return true
}

// Decide evaluates the live policies. The most restrictive matching policy wins
// (block > rate_limit > monitor > allow).
func (s *Store) Decide(method, route, principalRef string) Decision {
	now := s.o.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	best := Decision{Action: ActionAllow}
	rank := map[string]int{ActionAllow: 0, ActionMonitor: 1, ActionRateLimit: 2, ActionBlock: 3}
	for id, a := range s.live {
		if now.After(a.expires) || now.Before(a.notBefore.Add(-time.Minute)) {
			continue
		}
		if a.spec.Method != "" && a.spec.Method != "*" && a.spec.Method != method {
			continue
		}
		if !routeMatches(a.segments, route) {
			continue
		}
		if a.spec.PrincipalRef != "" && a.spec.PrincipalRef != principalRef {
			continue
		}
		d := Decision{PolicyID: id, Version: a.Version, Kind: a.Kind, Enforced: s.o.Enforcement && a.Mode == ModeEnforce}
		switch a.Kind {
		case KindMaskField:
			continue // masking is applied to the response by MaskFields, it is not a request verdict
		case KindBlockRoute, KindBlockPrincipal:
			d.Action, d.Reason = ActionBlock, "matched "+a.Kind
		case KindRateLimit:
			if !s.allow(id, principalRef, a.spec.LimitPerMinute, now) {
				d.Action, d.Reason = ActionRateLimit, "rate limit exceeded"
			} else {
				continue
			}
		}
		if !d.Enforced { // advisory: report the match, do not claim a block
			d.Reason += " (advisory: not enforced by this agent)"
			d.Action = ActionMonitor
		}
		if rank[d.Action] > rank[best.Action] {
			best = d
		}
	}
	return best
}

// MaskFields returns the response fields to mask for a route: the union of every live mask_field
// policy in enforce mode that matches. It is empty unless this agent is a declared enforcement point.
func (s *Store) MaskFields(method, route string) []string {
	if !s.o.Enforcement {
		return nil
	}
	now := s.o.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]bool{}
	var out []string
	for _, a := range s.live {
		if a.Kind != KindMaskField || a.Mode != ModeEnforce || now.After(a.expires) || now.Before(a.notBefore.Add(-time.Minute)) {
			continue
		}
		if a.spec.Method != "" && a.spec.Method != "*" && a.spec.Method != method || !routeMatches(a.segments, route) {
			continue
		}
		for _, f := range a.spec.Fields {
			if !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	return out
}

// Enforcing reports whether this store belongs to a declared enforcement point.
func (s *Store) Enforcing() bool { return s.o.Enforcement }

// allow is a fixed-window counter per (policy, principal). The map is bounded: past maxBuckets the
// table is reset, which can only make limiting more lenient, never block legitimate traffic.
func (s *Store) allow(policyID, principal string, limit int, now time.Time) bool {
	key := policyID + "|" + principal
	b := s.buckets[key]
	if b == nil {
		if len(s.buckets) >= maxBuckets {
			s.buckets = map[string]*bucket{}
		}
		b = &bucket{windowStart: now}
		s.buckets[key] = b
	}
	if now.Sub(b.windowStart) >= time.Minute {
		b.windowStart, b.count = now, 0
	}
	b.count++
	return b.count <= limit
}

// Info describes a live policy for the operational endpoint (no signatures, no secrets).
type Info struct {
	PolicyID  string `json:"policy_id"`
	Version   int    `json:"version"`
	Kind      string `json:"kind"`
	Mode      string `json:"mode"`
	ExpiresAt string `json:"expires_at"`
	Enforced  bool   `json:"enforced"`
}

// Active lists the live policies.
func (s *Store) Active() []Info {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Info, 0, len(s.live))
	for id, a := range s.live {
		out = append(out, Info{PolicyID: id, Version: a.Version, Kind: a.Kind, Mode: a.Mode, ExpiresAt: a.ExpiresAt,
			Enforced: s.o.Enforcement && a.Mode == ModeEnforce})
	}
	return out
}

// Count is the number of live policies.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.live)
}
