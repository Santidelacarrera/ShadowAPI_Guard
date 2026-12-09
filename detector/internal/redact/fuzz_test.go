package redact

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

func FuzzText(f *testing.F) {
	for _, s := range []string{"", "a@b.co", "Bearer abcdefgh12345", "4111 1111 1111 1111", "12.345.678-5", "eyJabcdef.eyJabcdef.sig", "x@y@z.com", "\xff\xfe", "0000000000000000000"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, counts := Text(in)
		if utf8.ValidString(in) && !utf8.ValidString(out) {
			t.Fatalf("valid UTF-8 in, invalid out: %q -> %q", in, out)
		}
		for k, n := range counts {
			if n <= 0 || k == "" {
				t.Fatalf("bad counts %v", counts)
			}
		}
		again, c2 := Text(out)
		if again != out || len(c2) != 0 {
			t.Fatalf("redaction must be idempotent: %q -> %q -> %q (%v)", in, out, again, c2)
		}
	})
}

func FuzzBody(f *testing.F) {
	f.Add(`{"password":"x","a":[{"email":"a@b.co"}]}`, 4096)
	f.Add(`[1,2,3]`, 3)
	f.Add(`{"a":`, 10)
	f.Add("\xff", 1)
	f.Fuzz(func(t *testing.T, body string, max int) {
		if max < 0 || max > 1<<16 {
			return
		}
		out, _, truncated := Body(body, max)
		if max > 0 && truncated && len(out) > max+len("[REDACTED:CARD]")*8 {
			t.Fatalf("a truncated body must stay near the limit: %d > %d", len(out), max)
		}
		if !truncated && json.Valid([]byte(body)) && len(body) > 0 && (body[0] == '{' || body[0] == '[') && !json.Valid([]byte(out)) {
			t.Fatalf("valid JSON must stay valid JSON: %q -> %q", body, out)
		}
	})
}
