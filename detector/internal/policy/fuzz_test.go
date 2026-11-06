package policy

import (
	"strings"
	"testing"
	"time"
)

func FuzzApplyEnvelope(f *testing.F) {
	f.Add("p1", 1, "block_route", "enforce", `{"method":"*","route":"/a"}`, "deadbeef", true)
	f.Add("p", 0, "rate_limit", "monitor", `{"route":"/x","limit_per_minute":-1}`, "", true)
	f.Add("m", 2, "mask_field", "enforce", `{"fields":["a.b[]"],"route":"/y"}`, "", true)
	f.Add("x", 1, "block_route", "enforce", `not json`, "", true)
	key := []byte(strings.Repeat("ab", 32))
	f.Fuzz(func(t *testing.T, id string, version int, kind, mode, spec, sig string, sign bool) {
		now := time.Now().UTC()
		s, err := NewStore(Options{TenantID: "t1", AgentID: "a1", Key: key, Enforcement: true})
		if err != nil {
			t.Fatal(err)
		}
		p := Signed{PolicyID: id, Version: version, Kind: kind, Mode: mode, Spec: spec,
			NotBefore: now.Add(-time.Minute).Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano), Signature: sig}
		if sign {
			p.Signature = Sign(key, "t1", "a1", p)
		}
		_, _ = s.Apply(Envelope{TenantID: "t1", AgentID: "a1", Policies: []Signed{p}})
		if !sign && s.Count() != 0 && sig != Sign(key, "t1", "a1", p) {
			t.Fatal("a policy with a wrong signature must never become live")
		}
		_ = s.Decide("GET", "/a", "")
		_ = s.MaskFields("GET", "/y")
	})
}
