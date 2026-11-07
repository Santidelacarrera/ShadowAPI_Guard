package bola

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

var safe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,24}$`)

// Metamorphic property of the ownership rule `/users/{id}` with claim `sub`: the verdict is a violation exactly when the
// object id in the path differs from the token's subject — whatever the query string, trailing slash or extra claims say.
func FuzzOwnershipVerdictMatchesTheClaim(f *testing.F) {
	f.Add("42", "42", "?expand=1", "")
	f.Add("42", "43", "", "/")
	f.Add("a", "b", "?id=b", "")
	f.Fuzz(func(t *testing.T, object, subject, query, trailing string) {
		if !safe.MatchString(object) || !safe.MatchString(subject) || strings.ContainsAny(query, "\x00") {
			t.Skip()
		}
		if query != "" && !strings.HasPrefix(query, "?") {
			query = "?" + query
		}
		if trailing != "" {
			trailing = "/"
		}
		payload, _ := json.Marshal(map[string]any{"sub": subject, "id": object, "role": "admin"})
		d := New([]Rule{{Template: "/users/{id}", Param: "id", Claim: "sub"}})
		v := d.Inspect("/users/"+object+trailing+query, jwt(string(payload)))
		if v.Violation != (object != subject) {
			t.Fatalf("object=%q subject=%q query=%q -> violation=%v", object, subject, query, v.Violation)
		}
	})
}

// Whatever bytes arrive in the path or the Authorization header, the detector never panics, never flags a request that
// carries no usable token (no identity, nothing to compare) and never reports a violation without naming the rule.
func FuzzInspectIsTotalAndNeverAccusesTheAnonymous(f *testing.F) {
	f.Add("/users/1/orders", "")
	f.Add("/users/1/orders", "Bearer not.a.jwt")
	f.Add("//..//%00", "Bearer ..")
	f.Add("/users/1/orders?x=%", "Bearer eyJhbGciOiJub25lIn0.e30.")
	f.Fuzz(func(t *testing.T, path, auth string) {
		d := New([]Rule{{Template: "/users/{id}/orders", Param: "id", Claim: "sub"}, {Template: "/accounts/{acc}", Param: "acc", Claim: "account"}})
		v := d.Inspect(path, auth)
		if v.Violation && v.Rule == nil {
			t.Fatalf("violation without a rule: %+v", v)
		}
		if _, err := Claims(auth); err != nil && v.Violation {
			t.Fatalf("an unauthenticated request was accused of a violation: %+v", v)
		}
		_ = d.Subject(auth)
		_ = d.Check(path, auth, 200)
		_ = d.Check(path, auth, 403)
	})
}
