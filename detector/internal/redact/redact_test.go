package redact

import (
	"strings"
	"testing"
)

func TestTextRedaction(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl"
	cases := []struct{ name, in, secret, kind string }{
		{"jwt", "token=" + jwt, jwt, KindJWT},
		{"bearer", "Authorization: Bearer abcdef123456", "abcdef123456", KindBearer},
		{"email", "contact john.doe+x@example.com now", "john.doe+x@example.com", KindEmail},
		{"card spaces", "pay 4111 1111 1111 1111 ok", "4111 1111 1111 1111", KindCard},
		{"card dashes", "4111-1111-1111-1111", "4111-1111-1111-1111", KindCard},
		{"rut dotted", "rut 12.345.678-5 ok", "12.345.678-5", KindRUT},
		{"rut plain k", "rut 1000005-K", "1000005-K", KindRUT},
	}
	for _, c := range cases {
		out, counts := Text(c.in)
		if strings.Contains(out, c.secret) || counts[c.kind] == 0 {
			t.Errorf("%s: secret survived or not counted: %q %v", c.name, out, counts)
		}
	}
	// 16 digits that fail Luhn are not a card: no false redaction of order numbers.
	if out, c := Text("order 1234567890123456"); out != "order 1234567890123456" || len(c) != 0 {
		t.Fatalf("non-card digits modified: %q %v", out, c)
	}
}

func TestBodyJSONStructural(t *testing.T) {
	in := `{"user":{"name":"Ana","email":"ana@example.com","password":"hunter2"},"tokens":[{"access_token":"abc"}],"n":5}`
	out, counts, trunc := Body(in, 4096)
	if trunc {
		t.Fatal("not truncated")
	}
	for _, leak := range []string{"hunter2", "ana@example.com", `"abc"`} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %s", leak, out)
		}
	}
	if !strings.Contains(out, `"n":5`) || !strings.Contains(out, "Ana") {
		t.Errorf("non sensitive data should survive: %s", out)
	}
	if counts[KindSecret] != 2 || counts[KindEmail] != 1 {
		t.Errorf("unexpected counts %v", counts)
	}
}

func TestBodyNonJSONAndTruncation(t *testing.T) {
	out, _, _ := Body("password=x email=a@b.co", 4096)
	if strings.Contains(out, "a@b.co") {
		t.Fatalf("email survived: %s", out)
	}
	long := strings.Repeat("é", 100) // 2 bytes per rune
	out, _, trunc := Body(long, 51)
	if !trunc || len(out) > 51 || !strings.HasSuffix(out, "é") {
		t.Fatalf("truncation must keep valid utf-8: len=%d trunc=%v", len(out), trunc)
	}
	// malformed JSON falls back to text redaction without panicking
	if out, _, _ := Body(`{"a": a@b.co`, 100); strings.Contains(out, "a@b.co") {
		t.Fatalf("malformed json leaked: %s", out)
	}
}

func TestIsSensitiveKey(t *testing.T) {
	for _, k := range []string{"password", "API-Key", "access_token", "Authorization", "clientSecret"} {
		if !IsSensitiveKey(k) {
			t.Errorf("%s should be sensitive", k)
		}
	}
	for _, k := range []string{"page", "limit", "name"} {
		if IsSensitiveKey(k) {
			t.Errorf("%s should not be sensitive", k)
		}
	}
}

func TestMarkersMatchControlPlaneVocabulary(t *testing.T) {
	// control-plane/app/schema.py reads ^\[REDACTED:([A-Z]+)\]$ to derive x-pii.
	out, _, _ := Body(`{"email":"a@b.co","token":"abc","rut":"12.345.678-5","card":"4111 1111 1111 1111"}`, 4096)
	for _, want := range []string{`"[REDACTED:EMAIL]"`, `"[REDACTED:SECRET]"`, `"[REDACTED:RUT]"`, `"[REDACTED:CARD]"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in %s", want, out)
		}
	}
}

func TestRUTBoundariesAndVerificationDigit(t *testing.T) {
	for _, in := range []string{"12.345.678-9", "x12.345.678-5", "12.345.678-5x", "ref-12.345.678-5-9"} {
		if out, c := Text(in); out != in || len(c) != 0 {
			t.Errorf("%q must not be treated as a RUT: %q %v", in, out, c)
		}
	}
	if out, _ := Text("a 12.345.678-5, b"); out != "a [REDACTED:RUT], b" {
		t.Errorf("punctuation after a RUT must not block redaction: %q", out)
	}
}
