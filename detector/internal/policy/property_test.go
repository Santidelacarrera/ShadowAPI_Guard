package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

var propKey = []byte(strings.Repeat("cd", 32))

func propStore(t *testing.T, enforcement bool, now func() time.Time) *Store {
	t.Helper()
	s, err := NewStore(Options{TenantID: "t1", AgentID: "a1", Key: propKey, Enforcement: enforcement, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mkSigned(id string, version int, kind, mode, spec string, now time.Time) Signed {
	p := Signed{PolicyID: id, Version: version, Kind: kind, Mode: mode, Spec: spec,
		NotBefore: now.Add(-time.Minute).Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano)}
	p.Signature = Sign(propKey, "t1", "a1", p)
	return p
}

// The honesty property of the whole product: an agent never reports a block it did not perform.
//   - passive agent (no inline enforcement): no decision is ever `enforced`, never block / rate_limit;
//   - monitor-mode policy: advisory only, even on an enforcing agent;
//   - any block / rate_limit that is returned is, by construction, an enforced one.
func FuzzDecideNeverOverclaimsEnforcement(f *testing.F) {
	f.Add("block_route", "enforce", `{"method":"*","route":"/a/{id}"}`, "GET", "/a/1", "p", true)
	f.Add("rate_limit", "enforce", `{"route":"/a","limit_per_minute":1}`, "GET", "/a", "p", false)
	f.Add("block_principal", "monitor", `{"principal_ref":"p","route":"/*"}`, "POST", "/x", "p", true)
	f.Add("mask_field", "enforce", `{"fields":["a"],"route":"/a"}`, "GET", "/a", "", true)
	f.Fuzz(func(t *testing.T, kind, mode, spec, method, route, principal string, enforcement bool) {
		now := time.Now().UTC()
		s := propStore(t, enforcement, func() time.Time { return now })
		_, _ = s.Apply(Envelope{TenantID: "t1", AgentID: "a1", Policies: []Signed{mkSigned("p1", 1, kind, mode, spec, now)}})
		for i := 0; i < 4; i++ { // repeated calls exercise the rate-limit bucket too
			d := s.Decide(method, route, principal)
			if !enforcement && (d.Enforced || d.Action == ActionBlock || d.Action == ActionRateLimit) {
				t.Fatalf("passive agent claimed enforcement: %+v", d)
			}
			if mode != ModeEnforce && (d.Enforced || d.Action == ActionBlock || d.Action == ActionRateLimit) {
				t.Fatalf("monitor-mode policy was reported as enforced: %+v", d)
			}
			if (d.Action == ActionBlock || d.Action == ActionRateLimit) && !d.Enforced {
				t.Fatalf("a block that is not enforced: %+v", d)
			}
		}
	})
}

// A rate limit of N per minute lets exactly min(calls, N) through for one principal and never more.
func FuzzRateLimitIsExact(f *testing.F) {
	f.Add(uint8(3), uint8(10))
	f.Add(uint8(1), uint8(1))
	f.Add(uint8(100), uint8(200))
	f.Fuzz(func(t *testing.T, limit, calls uint8) {
		if limit == 0 {
			t.Skip()
		}
		now := time.Now().UTC()
		s := propStore(t, true, func() time.Time { return now })
		spec := fmt.Sprintf(`{"route":"/r","limit_per_minute":%d}`, limit)
		if _, err := s.Apply(Envelope{TenantID: "t1", AgentID: "a1", Policies: []Signed{mkSigned("rl", 1, KindRateLimit, ModeEnforce, spec, now)}}); err != nil {
			t.Fatal(err)
		}
		allowed := 0
		for i := 0; i < int(calls); i++ {
			if s.Decide("GET", "/r", "pr").Action == ActionAllow {
				allowed++
			}
		}
		want := int(calls)
		if want > int(limit) {
			want = int(limit)
		}
		if allowed != want {
			t.Fatalf("limit=%d calls=%d allowed=%d want=%d", limit, calls, allowed, want)
		}
		if other := s.Decide("GET", "/r", "someone-else"); other.Action != ActionAllow {
			t.Fatalf("a fresh principal has its own budget: %+v", other)
		}
	})
}

// Lifecycle: random publish / replay / revoke sequences. Invariants: a live version is never older than the highest
// accepted one for that id (anti-rollback), nothing at or below a revoked version is ever live, and unsigned input never lands.
func FuzzPolicyLifecycle(f *testing.F) {
	f.Add([]byte{1, 2, 3, 9, 4, 1, 17})
	f.Add([]byte{5, 5, 5, 13, 1})
	f.Fuzz(func(t *testing.T, ops []byte) {
		now := time.Now().UTC()
		s := propStore(t, true, func() time.Time { return now })
		highest, revoked := 0, 0
		for _, b := range ops {
			v := int(b%8) + 1
			switch b >> 5 {
			case 0, 1, 2: // publish version v
				_, _ = s.Apply(Envelope{TenantID: "t1", AgentID: "a1", Policies: []Signed{mkSigned("x", v, KindBlockRoute, ModeEnforce, `{"route":"/z"}`, now)}})
			case 3: // forged: right shape, wrong signature
				p := mkSigned("x", v, KindBlockRoute, ModeEnforce, `{"route":"/z"}`, now)
				p.Signature = strings.Repeat("0", len(p.Signature))
				_, _ = s.Apply(Envelope{TenantID: "t1", AgentID: "a1", Policies: []Signed{p}})
				continue
			case 4, 5: // revoke up to v while re-sending an old policy
				_, _ = s.Apply(Envelope{TenantID: "t1", AgentID: "a1", Revoked: []Ref{{PolicyID: "x", Version: v}},
					Policies: []Signed{mkSigned("x", v, KindBlockRoute, ModeEnforce, `{"route":"/z"}`, now)}})
				if v > revoked {
					revoked = v
				}
			default: // wrong tenant: must be refused outright
				if _, err := s.Apply(Envelope{TenantID: "other", AgentID: "a1"}); err == nil {
					t.Fatal("an envelope for another tenant was accepted")
				}
				continue
			}
			for _, a := range s.Active() {
				if a.PolicyID != "x" {
					continue
				}
				if a.Version <= revoked {
					t.Fatalf("version %d is live although %d was revoked", a.Version, revoked)
				}
				if a.Version > highest {
					highest = a.Version
				}
				if a.Version < highest {
					t.Fatalf("rollback: version %d live after %d was accepted", a.Version, highest)
				}
			}
		}
	})
}
