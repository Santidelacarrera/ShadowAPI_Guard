// Package enforce is the agent's inline enforcement point: a reverse proxy placed in front of a
// service that applies the signed policies the agent holds (block, rate limit, response masking)
// BEFORE the request reaches the service or the response reaches the client.
//
// It exists only when the operator asks for it explicitly (AGENT_PROXY_LISTEN, which requires
// AGENT_MODE=proxy); the passive observer never turns into a proxy by itself. It fails secure:
// when a masking policy applies and the response cannot be masked reliably (not JSON, encoded,
// too large, malformed) the client gets a 502 instead of unmasked data.
package enforce

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// MaskValue replaces masked values.
const MaskValue = "[MASKED]"

// MaskJSON replaces the values found at the given dotted paths ("owner.email", "items[].price")
// and returns the rewritten document and how many values were masked. Numbers keep their exact
// textual form. A document that is not one JSON value is an error: the caller must not forward it.
func MaskJSON(body []byte, fields []string) ([]byte, int, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, 0, err
	}
	if dec.More() {
		return nil, 0, errors.New("trailing data after JSON value")
	}
	n := 0
	for _, f := range fields {
		segs := strings.Split(f, ".")
		if f == "" || containsEmpty(segs) {
			continue
		}
		n += maskPath(doc, segs)
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, 0, err
	}
	return bytes.TrimRight(out.Bytes(), "\n"), n, nil
}

func containsEmpty(segs []string) bool {
	for _, s := range segs {
		if s == "" || s == "[]" {
			return true
		}
	}
	return false
}

func maskPath(v any, segs []string) int {
	seg := segs[0]
	isArr := strings.HasSuffix(seg, "[]")
	key := strings.TrimSuffix(seg, "[]")
	switch node := v.(type) {
	case []any: // the root (or an intermediate value) is an array: the path applies to every element
		n := 0
		for _, el := range node {
			n += maskPath(el, segs)
		}
		return n
	case map[string]any:
		child, ok := node[key]
		if !ok {
			return 0
		}
		last := len(segs) == 1
		switch {
		case last && isArr:
			arr, ok := child.([]any)
			if !ok {
				return 0
			}
			for i := range arr {
				arr[i] = MaskValue
			}
			return len(arr)
		case last:
			node[key] = MaskValue
			return 1
		case isArr:
			arr, ok := child.([]any)
			if !ok {
				return 0
			}
			n := 0
			for _, el := range arr {
				n += maskPath(el, segs[1:])
			}
			return n
		default:
			return maskPath(child, segs[1:])
		}
	}
	return 0
}
