package transport

import (
	"encoding/pem"
	"net/http/httptest"
)

// pemOf returns the PEM of the certificate presented by an httptest TLS server.
func pemOf(s *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}
