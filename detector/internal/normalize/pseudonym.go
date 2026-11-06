package normalize

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// MinKeyBytes is the minimum accepted length of the pseudonymisation master key.
const MinKeyBytes = 32

// Pseudonymizer derives stable, keyed references for identifiers (HMAC-SHA256).
//
// The per-tenant key is derived from the master key and the tenant id, so two tenants
// that happen to share a master key still produce unrelated references for the same
// identifier. This is pseudonymisation: the holder of the key can recompute a reference
// for a known identifier, so the key must be protected and rotated (KeyID labels the
// generation). Plain unkeyed hashes are deliberately not used: low-entropy identifiers
// (sequential ids, emails) would be reversible by dictionary.
type Pseudonymizer struct {
	key   []byte
	keyID string
}

// NewPseudonymizer builds a pseudonymizer for one tenant.
func NewPseudonymizer(masterKey []byte, tenantID, keyID string) (*Pseudonymizer, error) {
	if len(masterKey) < MinKeyBytes {
		return nil, errors.New("pseudonymisation key shorter than 32 bytes")
	}
	if tenantID == "" || keyID == "" {
		return nil, errors.New("tenant id and key id are required")
	}
	m := hmac.New(sha256.New, masterKey)
	m.Write([]byte("shadowapi/pseudonym/v1/tenant/" + tenantID))
	return &Pseudonymizer{key: m.Sum(nil), keyID: keyID}, nil
}

// KeyID identifies the key generation the references were produced with.
func (p *Pseudonymizer) KeyID() string { return p.keyID }

// Ref returns a 128-bit reference for value inside a domain ("principal", "object").
// Domain separation prevents a principal reference from matching an object reference.
func (p *Pseudonymizer) Ref(domain, value string) string {
	m := hmac.New(sha256.New, p.key)
	m.Write([]byte(domain))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil)[:16])
}
