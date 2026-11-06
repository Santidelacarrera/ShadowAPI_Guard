package enforce

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/normalize"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/policy"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/telemetry"
)

// Observation is what the proxy reports about a request it handled. It is the same raw material
// a probe would send; the agent turns it into a contract event through its normal pipeline.
type Observation struct {
	Method        string
	Path          string // request target including the query (normalised downstream)
	Host          string
	Authorization string
	Status        int
	ContentType   string
	RespBody      string // only when body capture is enabled; the pipeline redacts it
	DurationMS    float64
	RequestID     string
}

// Options configures a Proxy.
type Options struct {
	Upstream *url.URL
	Store    *policy.Store
	Pseudo   *normalize.Pseudonymizer
	// Subject resolves the authenticated identity from the Authorization header ("" when unknown).
	Subject func(authorization string) string
	// Observe receives every handled request, including the ones the proxy refused.
	Observe       func(Observation)
	Metrics       *telemetry.Metrics
	Log           *slog.Logger
	MaxBodyBytes  int64
	CaptureBodies bool
	Transport     http.RoundTripper
}

// Proxy implements http.Handler.
type Proxy struct {
	o  Options
	rp *httputil.ReverseProxy
}

type ctxKey struct{}

// reqState carries per-request facts from the handler to ModifyResponse and back.
type reqState struct {
	route    string
	status   int
	respBody string
	ctype    string
	masked   int
}

// New validates options and builds the proxy.
func New(o Options) (*Proxy, error) {
	switch {
	case o.Upstream == nil || (o.Upstream.Scheme != "http" && o.Upstream.Scheme != "https") || o.Upstream.Host == "":
		return nil, errors.New("enforce: upstream must be an absolute http(s) URL")
	case o.Upstream.User != nil:
		return nil, errors.New("enforce: upstream must not embed credentials")
	case o.Store == nil || o.Metrics == nil || o.Observe == nil:
		return nil, errors.New("enforce: store, metrics and observer are required")
	case o.MaxBodyBytes < 1024:
		return nil, errors.New("enforce: body limit must be at least 1 KiB")
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Transport == nil {
		o.Transport = &http.Transport{
			Proxy:                 nil, // never route the protected service's traffic through an environment proxy
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConnsPerHost:   64,
		}
	}
	p := &Proxy{o: o}
	p.rp = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(o.Upstream)
			r.SetXForwarded()
			// Ask for an unencoded body: a gzip stream cannot be masked, and refusing it would be an outage.
			r.Out.Header.Set("Accept-Encoding", "identity")
		},
		Transport:      o.Transport,
		ModifyResponse: p.modifyResponse,
		ErrorHandler:   p.errorHandler,
	}
	return p, nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	route, ok := normalize.Route(r.URL.RequestURI())
	if !ok {
		http.Error(w, "bad request", http.StatusBadRequest) // an unparseable target is never forwarded
		return
	}
	auth := r.Header.Get("Authorization")
	principal := ""
	if p.o.Subject != nil && p.o.Pseudo != nil {
		if sub := p.o.Subject(auth); sub != "" {
			principal = p.o.Pseudo.Ref("principal", sub)
		}
	}
	d := p.o.Store.Decide(r.Method, route, principal)
	p.o.Metrics.PolicyDecisions.With(d.Action).Inc()
	st := &reqState{route: route}
	switch {
	case d.Action == policy.ActionBlock && d.Enforced:
		p.o.Log.Warn("request blocked by policy", "stream", "security", "policy_id", d.PolicyID, "version", d.Version, "route", route)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-ShadowAPI-Policy", d.PolicyID)
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"blocked by security policy"}`)
		st.status = http.StatusForbidden
	case d.Action == policy.ActionRateLimit && d.Enforced:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "60")
		w.Header().Set("X-ShadowAPI-Policy", d.PolicyID)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"rate limit exceeded"}`)
		st.status = http.StatusTooManyRequests
	default:
		p.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, st)))
		if st.status == 0 {
			st.status = http.StatusBadGateway
		}
	}
	p.o.Observe(Observation{
		Method: r.Method, Path: r.URL.RequestURI(), Host: r.Host, Authorization: auth, Status: st.status, ContentType: st.ctype,
		RespBody: st.respBody, DurationMS: float64(time.Since(start).Microseconds()) / 1000, RequestID: r.Header.Get("X-Request-Id"),
	})
}

var errCannotMask = errors.New("response cannot be masked reliably")

func (p *Proxy) modifyResponse(resp *http.Response) error {
	st, _ := resp.Request.Context().Value(ctxKey{}).(*reqState)
	if st == nil {
		return nil
	}
	st.status = resp.StatusCode
	st.ctype = resp.Header.Get("Content-Type")
	fields := p.o.Store.MaskFields(resp.Request.Method, st.route)
	if len(fields) == 0 && !p.o.CaptureBodies {
		return nil
	}
	mt, _, _ := mime.ParseMediaType(st.ctype)
	isJSON := mt == "application/json" || strings.HasSuffix(mt, "+json")
	if !isJSON {
		return nil // nothing structured to mask or infer from
	}
	// From here on a masking policy applies: any doubt must end in refusing to forward the body.
	if resp.Header.Get("Content-Encoding") != "" {
		if len(fields) > 0 {
			return errCannotMask
		}
		return nil
	}
	if resp.ContentLength > p.o.MaxBodyBytes {
		if len(fields) > 0 {
			return errCannotMask
		}
		return nil
	}
	buf, err := io.ReadAll(io.LimitReader(resp.Body, p.o.MaxBodyBytes+1))
	if err != nil {
		return err
	}
	if int64(len(buf)) > p.o.MaxBodyBytes {
		if len(fields) > 0 {
			return errCannotMask
		}
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(buf), resp.Body), resp.Body} // too big to capture: stream it unchanged
		return nil
	}
	_ = resp.Body.Close()
	if p.o.CaptureBodies {
		st.respBody = string(buf)
	}
	out := buf
	if len(fields) > 0 {
		masked, n, err := MaskJSON(buf, fields)
		if err != nil {
			return errCannotMask
		}
		out, st.masked = masked, n
		if n > 0 {
			p.o.Metrics.PolicyDecisions.With("mask").Inc()
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.Header.Del("Etag") // the representation changed
	return nil
}

func (p *Proxy) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	if st, _ := r.Context().Value(ctxKey{}).(*reqState); st != nil {
		st.status = http.StatusBadGateway
	}
	if errors.Is(err, errCannotMask) {
		p.o.Log.Warn("response withheld: a masking policy applies but the body could not be masked", "stream", "security", "route", fmt.Sprint(r.URL.Path))
	} else {
		p.o.Log.Warn("upstream error", "stream", "ops", "error", errClass(err))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = io.WriteString(w, `{"error":"bad gateway"}`)
}

// errClass avoids logging URLs or hostnames from transport errors.
func errClass(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "client_canceled"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	default:
		return "upstream_unreachable"
	}
}
