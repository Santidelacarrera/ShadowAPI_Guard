// Package redact removes secrets and obvious personal data from text and JSON before it
// can leave the agent. It is pattern based: it reduces exposure, it does not guarantee
// that free text is free of personal data. The control plane redacts again (defence in depth).
package redact

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Redaction kinds, also the keys of the redaction counters.
const (
	KindJWT    = "jwt"
	KindBearer = "bearer"
	KindEmail  = "email"
	KindCard   = "card"
	KindRUT    = "rut"
	KindSecret = "secret_field"
)

// Typed markers. They are deliberately identical to the ones produced by the control
// plane (control-plane/app/pii.py): its schema inference reads "[REDACTED:<KIND>]" to
// flag PII fields (x-pii), so an untyped mask here would blind specification-drift
// detection to what kind of data leaked. The control plane leaves existing markers alone.
const (
	markerToken  = "[REDACTED:TOKEN]"
	markerEmail  = "[REDACTED:EMAIL]"
	markerCard   = "[REDACTED:CARD]"
	markerRUT    = "[REDACTED:RUT]"
	markerSecret = "[REDACTED:SECRET]"
)

var (
	jwtRe    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*`)
	bearerRe = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	emailRe  = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	cardRe   = regexp.MustCompile(`\d(?:[ -]?\d){12,18}`)
	rutRe    = regexp.MustCompile(`\d{1,2}\.?\d{3}\.?\d{3}-[\dkK]`)
)

// sensitiveKeys are JSON field names (normalised) whose values are always masked.
var sensitiveKeys = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "pass": true, "secret": true, "clientsecret": true,
	"token": true, "accesstoken": true, "refreshtoken": true, "idtoken": true, "apikey": true,
	"authorization": true, "cookie": true, "setcookie": true, "session": true, "sessionid": true,
	"privatekey": true, "creditcard": true, "cardnumber": true, "cvv": true, "cvc": true, "pin": true,
	"ssn": true, "otp": true, "mfacode": true,
}

// IsSensitiveKey reports whether a field/parameter name denotes a credential or secret.
func IsSensitiveKey(name string) bool {
	return sensitiveKeys[normaliseKey(name)]
}

func normaliseKey(k string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(k) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Counts maps a redaction kind to the number of replacements.
type Counts map[string]int

func (c Counts) add(kind string, n int) {
	if n > 0 {
		c[kind] += n
	}
}

// Text masks tokens, emails and card numbers in free text.
func Text(s string) (string, Counts) {
	c := Counts{}
	return text(s, c), c
}

func text(s string, c Counts) string {
	always := func(string) bool { return true }
	s = replaceCount(jwtRe, s, c, KindJWT, markerToken, always)
	s = replaceCount(bearerRe, s, c, KindBearer, markerToken, always)
	s = replaceCount(emailRe, s, c, KindEmail, markerEmail, always)
	s = replaceRUT(s, c)
	return replaceCount(cardRe, s, c, KindCard, markerCard, luhnValid)
}

func replaceCount(re *regexp.Regexp, s string, c Counts, kind, marker string, accept func(string) bool) string {
	n := 0
	out := re.ReplaceAllStringFunc(s, func(m string) string {
		if !accept(m) {
			return m
		}
		n++
		return marker
	})
	c.add(kind, n)
	return out
}

// replaceRUT masks Chilean RUTs whose verification digit is correct and that are not
// glued to other word characters (Go's regexp has no look-around, so the boundaries are
// checked by hand).
func replaceRUT(s string, c Counts) string {
	locs := rutRe.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	last, n := 0, 0
	for _, l := range locs {
		start, end := l[0], l[1]
		if start > 0 && isWordOrDotDash(s[start-1]) || end < len(s) && isWordOrDash(s[end]) || !rutValid(s[start:end]) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(markerRUT)
		last, n = end, n+1
	}
	b.WriteString(s[last:])
	c.add(KindRUT, n)
	return b.String()
}

func isWordOrDash(ch byte) bool {
	return ch == '-' || ch == '_' || (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
}
func isWordOrDotDash(ch byte) bool { return ch == '.' || isWordOrDash(ch) }

// rutValid checks the modulo-11 verification digit.
func rutValid(rut string) bool {
	body, dv, ok := strings.Cut(strings.ReplaceAll(rut, ".", ""), "-")
	if !ok || len(dv) != 1 {
		return false
	}
	sum, mul := 0, 2
	for i := len(body) - 1; i >= 0; i-- {
		sum += int(body[i]-'0') * mul
		if mul++; mul > 7 {
			mul = 2
		}
	}
	want := 11 - sum%11
	var exp byte
	switch want {
	case 11:
		exp = '0'
	case 10:
		exp = 'K'
	default:
		exp = byte('0' + want)
	}
	return strings.ToUpper(dv)[0] == exp
}

func luhnValid(s string) bool {
	sum, double, digits := 0, false, 0
	for i := len(s) - 1; i >= 0; i-- {
		ch := s[i]
		if ch < '0' || ch > '9' {
			continue
		}
		d := int(ch - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
		digits++
	}
	return digits >= 13 && digits <= 19 && sum%10 == 0
}

// Body redacts an HTTP body. JSON is processed structurally (sensitive field names are
// masked whatever their value, string values are text-redacted); anything else falls
// back to text redaction. The result is truncated to max bytes (on a rune boundary).
func Body(body string, max int) (string, Counts, bool) {
	c := Counts{}
	truncated := false
	if max > 0 && len(body) > max {
		body, truncated = truncateUTF8(body, max), true
	}
	trimmed := strings.TrimSpace(body)
	if !truncated && len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		var v any
		if err := json.Unmarshal([]byte(trimmed), &v); err == nil {
			out, err := json.Marshal(walk(v, c))
			if err == nil {
				return string(out), c, false
			}
		}
	}
	return text(body, c), c, truncated
}

func walk(v any, c Counts) any {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if sensitiveKeys[normaliseKey(k)] {
				if val != nil {
					c.add(KindSecret, 1)
					t[k] = markerSecret
				}
				continue
			}
			t[k] = walk(val, c)
		}
		return t
	case []any:
		for i := range t {
			t[i] = walk(t[i], c)
		}
		return t
	case string:
		return text(t, c)
	default:
		return v
	}
}

func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }
