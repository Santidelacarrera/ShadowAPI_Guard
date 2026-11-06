package enforce

import (
	"encoding/json"
	"strings"
	"testing"
)

func FuzzMaskJSON(f *testing.F) {
	f.Add(`{"a":{"b":[{"c":1}]},"d":"x"}`, "a.b[].c,d")
	f.Add(`[{"s":1}]`, "s")
	f.Add(`{"a":`, "a")
	f.Add(`{}`, "[].,..")
	f.Fuzz(func(t *testing.T, body, fields string) {
		out, n, err := MaskJSON([]byte(body), strings.Split(fields, ","))
		if err != nil {
			if out != nil {
				t.Fatal("an error must never come with a body to forward")
			}
			return
		}
		if !json.Valid(out) {
			t.Fatalf("masking a valid document must produce a valid document: %q -> %q", body, out)
		}
		if n < 0 {
			t.Fatal("negative count")
		}
	})
}
