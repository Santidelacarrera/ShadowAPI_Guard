package normalize

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func FuzzNormalize(f *testing.F) {
	f.Add("GET", "/users/42/orders", "page=2&token=S", "api.local", "application/json")
	f.Add("POST", "/a%20b/c", "", "[::1]:80", "x")
	f.Add("get", "/", "k", "", "")
	f.Add("DELETE", "/reset/Zk3p9Qw2Lm8Xv4Tb7Nc1Hd5", "=&=&", "h", "\x00")
	p, _ := NewPseudonymizer([]byte(strings.Repeat("k", 32)), "t1", "k1")
	n, err := New(Options{TenantID: "t1", AgentID: "a1", HeaderAllowlist: []string{"content-type"}, ObjectRefs: true, Pseudo: p,
		Now: func() time.Time { return time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC) }})
	if err != nil {
		f.Fatal(err)
	}
	const secret = "ZZSECRETVALUEZZ"
	f.Fuzz(func(t *testing.T, method, path, query, host, ctype string) {
		path = strings.NewReplacer("?", "", "#", "").Replace(path)
		query = strings.NewReplacer("#", "").Replace(query)
		target := path + "?" + query + "&leak=" + secret
		ev, err := n.Normalize(Input{Method: method, Path: target, Host: host, Status: 200, ContentType: ctype,
			Headers: map[string]string{"content-type": ctype, "authorization": "Bearer " + secret}, Subject: secret, ReqBody: secret, RespBody: secret})
		if err != nil {
			return // refusing is always allowed
		}
		if verr := ev.Validate(); verr != nil {
			t.Fatalf("a produced event must satisfy the contract: %v (%q %q)", verr, method, target)
		}
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), secret) {
			t.Fatalf("a secret reached the event: %s", raw)
		}
		if strings.ContainsAny(ev.Request.Route, "?#") {
			t.Fatalf("route must not contain a query or fragment: %q", ev.Request.Route)
		}
	})
}
