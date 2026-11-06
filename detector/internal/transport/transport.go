// Package transport delivers batches of contract events to a destination. The pipeline
// only knows the Sink interface, so changing the endpoint, the wire format or the
// destination's implementation never touches capture or normalisation.
package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/config"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
)

// Item is a normalised event together with its serialised form (marshalled once).
type Item struct {
	Event *contract.Event
	Raw   []byte
}

// Batch is one delivery unit. ID is stable across retries and serves as the
// idempotency key; Items must not be retained after Send returns.
type Batch struct {
	ID    string
	Items []Item
}

// Sink delivers a batch. Implementations must be safe for concurrent use and must
// return a *Error to describe failures.
type Sink interface {
	Name() string
	Send(ctx context.Context, b Batch) error
}

// Error kinds, also metric label values.
const (
	KindConnect = "connect"
	KindTimeout = "timeout"
	KindTLS     = "tls"
	KindStatus  = "status"
	KindAuth    = "auth"
	KindOther   = "other"
)

// Error describes a failed delivery attempt. Its message never includes credentials.
type Error struct {
	Kind       string
	Status     int
	Retryable  bool
	RetryAfter time.Duration
	Err        error
}

func (e *Error) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("delivery failed: %s (http %d)", e.Kind, e.Status)
	}
	return fmt.Sprintf("delivery failed: %s: %v", e.Kind, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

// NewHTTPClient builds the HTTP client used by every sink: certificate validation is
// always on (system roots plus an optional private CA), TLS >= 1.2, optional client
// certificate (mTLS), bounded timeouts and no redirect following, so a credential is
// never replayed to a host the operator did not configure.
func NewHTTPClient(t config.Transport, maxIdle int) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if t.CAFile != "" {
		pem, err := os.ReadFile(t.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file contains no valid certificate")
		}
		tlsCfg.RootCAs = pool
	}
	if t.ClientCert != "" {
		cert, err := tls.LoadX509KeyPair(t.ClientCert, t.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("load client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return &http.Client{
		Timeout: t.RequestTO,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSClientConfig:       tlsCfg,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: t.RequestTO,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConnsPerHost:   maxIdle,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// do executes req and maps the outcome to nil or *Error.
func do(c *http.Client, req *http.Request) error {
	resp, err := c.Do(req)
	if err != nil {
		return classifyNetwork(req.Context(), err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // drain so the connection is reused
	return classifyStatus(resp)
}

func classifyNetwork(ctx context.Context, err error) *Error {
	e := &Error{Kind: KindOther, Retryable: true, Err: err}
	if ctx.Err() != nil {
		e.Retryable = false // the caller gave up; the pipeline decides what that means
		return e
	}
	var ne net.Error
	var certErr *tls.CertificateVerificationError
	var opErr *net.OpError
	switch {
	case errors.As(err, &certErr):
		e.Kind = KindTLS
	case errors.As(err, &ne) && ne.Timeout():
		e.Kind = KindTimeout
	case errors.As(err, &opErr):
		e.Kind = KindConnect
	}
	return e
}

func classifyStatus(resp *http.Response) error {
	code := resp.StatusCode
	if code >= 200 && code < 300 {
		return nil
	}
	e := &Error{Kind: KindStatus, Status: code}
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		e.Kind = KindAuth // retrying with the same credential cannot succeed
	case code == http.StatusRequestTimeout || code == http.StatusTooManyRequests:
		e.Retryable = true
		e.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
	case code >= 500:
		e.Retryable = true
		e.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
	}
	return e
}

func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}
