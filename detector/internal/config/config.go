// Package config loads and validates the agent configuration from the environment.
// Every critical problem is reported at once and the agent refuses to start: an agent
// that silently runs with a wrong tenant, a weak key or a plaintext credential channel
// is worse than one that does not run.
package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/internal/contract"
)

const (
	TransportLegacy = "legacy" // control plane POST /events (pre-contract format), kept for compatibility
	TransportV1     = "v1"     // versioned contract batches POST {url}/v1/events
)

// Config is the validated configuration. Secrets are held by value only where unavoidable
// and are never printed: Config deliberately has no String method that includes them.
type Config struct {
	ListenAddr  string
	IntakeToken Secret // optional shared secret probes must present; empty disables the check

	TenantID    string
	AgentID     string
	ServiceName string
	Environment string
	Direction   string
	Mode        string

	Transport Transport
	Pipeline  Pipeline
	Spool     Spool
	Privacy   Privacy
	Intake    Intake
	Policy    Policy
	Proxy     Proxy
	LogLevel  slog.Level
}

type Transport struct {
	Kind          string
	URL           string
	Credential    Secret
	AllowInsecure bool
	CAFile        string
	ClientCert    string
	ClientKey     string
	RequestTO     time.Duration
	MaxAttempts   int
	BackoffBase   time.Duration
	BackoffMax    time.Duration
}

type Pipeline struct {
	QueueSize       int
	Workers         int
	BatchMaxEvents  int
	BatchMaxBytes   int
	FlushInterval   time.Duration
	ShutdownTimeout time.Duration
}

// Spool configures the optional durable queue for undeliverable events (empty Dir = disabled).
type Spool struct {
	Dir            string
	MaxBytes       int64
	MaxAge         time.Duration
	ReplayInterval time.Duration
}

type Privacy struct {
	HeaderAllowlist []string
	CaptureBodies   bool
	MaxBodyBytes    int
	PseudonymKey    []byte
	PseudonymKeyID  string
	ObjectRefs      bool
}

// Policy configures the optional policy client (phase 8). Enforcement means an inline component
// acts on /decide answers; it is never implied by passive observation.
type Policy struct {
	Enabled     bool
	Key         Secret
	Interval    time.Duration
	Enforcement bool
}

// Proxy configures the inline enforcement proxy (phase 8). It is opt-in and requires AGENT_MODE=proxy:
// traffic only crosses the agent when the operator deliberately routes it there.
type Proxy struct {
	Listen       string
	Upstream     string
	MaxBodyBytes int64
}

type Intake struct {
	MaxRequestBytes int64
	MaxEvents       int
	MaxPathBytes    int
}

// Secret is a credential that supports rotation: file-backed secrets are re-read
// (at most every RefreshEvery) so a rotated file takes effect without a restart.
type Secret struct{ src *secretSource }

type secretSource struct {
	static string
	path   string
	mu     sync.Mutex
	cached string
	read   time.Time
}

const refreshEvery = 30 * time.Second

// Set reports whether a credential is configured.
func (s Secret) Set() bool { return s.src != nil }

// Value returns the current secret, or "" when unset or unreadable.
func (s Secret) Value() string {
	if s.src == nil {
		return ""
	}
	if s.src.path == "" {
		return s.src.static
	}
	s.src.mu.Lock()
	defer s.src.mu.Unlock()
	if time.Since(s.src.read) < refreshEvery && s.src.cached != "" {
		return s.src.cached
	}
	if raw, err := os.ReadFile(s.src.path); err == nil {
		s.src.cached, s.src.read = strings.TrimSpace(string(raw)), time.Now()
	}
	return s.src.cached
}

// String never reveals the secret.
func (s Secret) String() string {
	if s.src == nil {
		return "<unset>"
	}
	return "<redacted>"
}

// Load reads and validates the configuration; getenv is injectable for tests.
func Load(getenv func(string) string) (*Config, error) {
	l := &loader{get: getenv}
	c := &Config{}

	c.ListenAddr = l.str("LISTEN_ADDR", ":8081")
	c.TenantID = l.id("AGENT_TENANT_ID", true)
	c.AgentID = l.id("AGENT_ID", true)
	c.ServiceName = l.id("AGENT_SERVICE_NAME", false)
	c.Environment = l.id("AGENT_ENVIRONMENT", false)
	c.Direction = l.oneOf("AGENT_DIRECTION", contract.DirectionUnknown, contract.DirectionInbound, contract.DirectionOutbound, contract.DirectionUnknown)
	c.Mode = l.oneOf("AGENT_MODE", contract.ModePassive, contract.ModePassive, contract.ModeProxy)
	c.LogLevel = l.level("AGENT_LOG_LEVEL")
	c.IntakeToken = l.secret("AGENT_INTAKE_TOKEN", "AGENT_INTAKE_TOKEN_FILE")

	t := &c.Transport
	t.Kind = l.oneOf("AGENT_TRANSPORT", TransportLegacy, TransportLegacy, TransportV1)
	if t.Kind == TransportV1 {
		t.URL = l.str("AGENT_SAAS_URL", "")
		if t.URL == "" {
			l.fail("AGENT_SAAS_URL is required when AGENT_TRANSPORT=v1")
		}
		t.Credential = l.secret("AGENT_API_KEY", "AGENT_API_KEY_FILE")
		if !t.Credential.Set() {
			l.fail("AGENT_API_KEY or AGENT_API_KEY_FILE is required when AGENT_TRANSPORT=v1")
		}
	} else {
		t.URL = l.str("CONTROL_PLANE_URL", "http://localhost:8000")
		t.Credential = l.secret("AGENT_API_KEY", "AGENT_API_KEY_FILE")
		if !t.Credential.Set() { // backwards compatibility with the pre-contract detector
			if v := l.get("API_KEY"); v != "" {
				t.Credential = Secret{&secretSource{static: v}}
			}
		}
	}
	t.AllowInsecure = l.boolean("AGENT_ALLOW_INSECURE_TRANSPORT", false)
	t.CAFile = l.str("AGENT_TLS_CA_FILE", "")
	t.ClientCert = l.str("AGENT_TLS_CLIENT_CERT_FILE", "")
	t.ClientKey = l.str("AGENT_TLS_CLIENT_KEY_FILE", "")
	if (t.ClientCert == "") != (t.ClientKey == "") {
		l.fail("AGENT_TLS_CLIENT_CERT_FILE and AGENT_TLS_CLIENT_KEY_FILE must be set together")
	}
	t.RequestTO = l.duration("AGENT_REQUEST_TIMEOUT", 10*time.Second, time.Second, 2*time.Minute)
	t.MaxAttempts = l.integer("AGENT_MAX_ATTEMPTS", 5, 1, 20)
	t.BackoffBase = l.duration("AGENT_BACKOFF_BASE", 200*time.Millisecond, 10*time.Millisecond, time.Minute)
	t.BackoffMax = l.duration("AGENT_BACKOFF_MAX", 10*time.Second, 100*time.Millisecond, 10*time.Minute)
	if t.BackoffMax < t.BackoffBase {
		l.fail("AGENT_BACKOFF_MAX must not be smaller than AGENT_BACKOFF_BASE")
	}
	l.checkURL(t)

	p := &c.Pipeline
	p.QueueSize = l.integer("AGENT_QUEUE_SIZE", 10000, 1, 1_000_000)
	p.Workers = l.integer("AGENT_WORKERS", 2, 1, 32)
	p.BatchMaxEvents = l.integer("AGENT_BATCH_MAX_EVENTS", 200, 1, 5000)
	p.BatchMaxBytes = l.integer("AGENT_BATCH_MAX_BYTES", 1<<20, 1024, 16<<20)
	p.FlushInterval = l.duration("AGENT_FLUSH_INTERVAL", 500*time.Millisecond, 10*time.Millisecond, time.Minute)
	p.ShutdownTimeout = l.duration("AGENT_SHUTDOWN_TIMEOUT", 15*time.Second, time.Second, 5*time.Minute)

	sp := &c.Spool
	sp.Dir = l.str("AGENT_SPOOL_DIR", "")
	sp.MaxBytes = int64(l.integer("AGENT_SPOOL_MAX_MB", 256, 1, 65536)) << 20
	sp.MaxAge = l.duration("AGENT_SPOOL_MAX_AGE", 24*time.Hour, time.Minute, 30*24*time.Hour)
	sp.ReplayInterval = l.duration("AGENT_SPOOL_REPLAY_INTERVAL", 15*time.Second, time.Second, 10*time.Minute)

	pv := &c.Privacy
	pv.HeaderAllowlist = l.headerAllowlist("AGENT_HEADER_ALLOWLIST", []string{"content-type", "accept"})
	pv.CaptureBodies = l.boolean("AGENT_CAPTURE_BODIES", false)
	pv.MaxBodyBytes = l.integer("AGENT_MAX_BODY_BYTES", 8192, 64, contract.MaxBodySampleLen)
	pv.PseudonymKeyID = l.str("AGENT_PSEUDONYM_KEY_ID", "k1")
	if !contract.IsValidID(pv.PseudonymKeyID) {
		l.fail("AGENT_PSEUDONYM_KEY_ID is malformed")
	}
	pv.PseudonymKey = l.pseudonymKey()
	pv.ObjectRefs = l.boolean("AGENT_OBJECT_REFS", true)

	in := &c.Intake
	in.MaxRequestBytes = int64(l.integer("AGENT_INTAKE_MAX_BYTES", 8<<20, 1024, 64<<20))
	in.MaxEvents = l.integer("AGENT_INTAKE_MAX_EVENTS", 5000, 1, 100_000)
	in.MaxPathBytes = l.integer("AGENT_INTAKE_MAX_PATH_BYTES", 4096, 16, contract.MaxRouteLen*4)

	po := &c.Policy
	po.Enabled = l.boolean("AGENT_POLICY_ENABLED", false)
	po.Interval = l.duration("AGENT_POLICY_INTERVAL", 30*time.Second, 2*time.Second, time.Hour)
	po.Enforcement = l.boolean("AGENT_ENFORCEMENT", false)
	po.Key = l.secret("AGENT_POLICY_KEY", "AGENT_POLICY_KEY_FILE")
	if po.Enabled {
		if t.Kind != TransportV1 {
			l.fail("AGENT_POLICY_ENABLED requires AGENT_TRANSPORT=v1 (policies come from the versioned SaaS API)")
		}
		if !po.Key.Set() {
			l.fail("AGENT_POLICY_KEY or AGENT_POLICY_KEY_FILE is required when AGENT_POLICY_ENABLED=true")
		} else if len(po.Key.Value()) < 32 {
			l.fail("AGENT_POLICY_KEY is shorter than 32 characters")
		}
	}
	px := &c.Proxy
	px.Listen = l.str("AGENT_PROXY_LISTEN", "")
	px.Upstream = l.str("AGENT_PROXY_UPSTREAM", "")
	px.MaxBodyBytes = int64(l.integer("AGENT_PROXY_MAX_BODY_BYTES", 1<<20, 1024, 16<<20))
	if px.Listen != "" {
		if c.Mode != contract.ModeProxy {
			l.fail("AGENT_PROXY_LISTEN requires AGENT_MODE=proxy: the agent never becomes an inline proxy implicitly")
		}
		if u, err := url.Parse(px.Upstream); err != nil || px.Upstream == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			l.fail("AGENT_PROXY_UPSTREAM must be an absolute http(s) URL without credentials when AGENT_PROXY_LISTEN is set")
		}
		if px.Listen == c.ListenAddr {
			l.fail("AGENT_PROXY_LISTEN must differ from LISTEN_ADDR (the intake)")
		}
	} else if px.Upstream != "" {
		l.fail("AGENT_PROXY_UPSTREAM is set but AGENT_PROXY_LISTEN is not")
	}
	if po.Enforcement && (!po.Enabled || c.Mode != contract.ModeProxy) {
		l.fail("AGENT_ENFORCEMENT=true requires AGENT_POLICY_ENABLED=true and AGENT_MODE=proxy: a passive agent cannot enforce anything")
	}

	if err := errors.Join(l.errs...); err != nil {
		return nil, err
	}
	return c, nil
}

type loader struct {
	get  func(string) string
	errs []error
}

func (l *loader) fail(format string, a ...any) { l.errs = append(l.errs, fmt.Errorf(format, a...)) }

func (l *loader) str(key, def string) string {
	if v := strings.TrimSpace(l.get(key)); v != "" {
		return v
	}
	return def
}

func (l *loader) id(key string, required bool) string {
	v := strings.TrimSpace(l.get(key))
	switch {
	case v == "" && required:
		l.fail("%s is required", key)
	case v != "" && !contract.IsValidID(v):
		l.fail("%s is malformed (allowed: letters, digits, . _ : -, up to 128 chars)", key)
		return ""
	}
	return v
}

func (l *loader) oneOf(key, def string, allowed ...string) string {
	v := strings.ToLower(l.str(key, def))
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	l.fail("%s must be one of %s", key, strings.Join(allowed, "|"))
	return def
}

func (l *loader) boolean(key string, def bool) bool {
	v := strings.TrimSpace(l.get(key))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.fail("%s must be true or false", key)
		return def
	}
	return b
}

func (l *loader) integer(key string, def, lo, hi int) int {
	v := strings.TrimSpace(l.get(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		l.fail("%s must be an integer between %d and %d", key, lo, hi)
		return def
	}
	return n
}

func (l *loader) duration(key string, def, lo, hi time.Duration) time.Duration {
	v := strings.TrimSpace(l.get(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < lo || d > hi {
		l.fail("%s must be a duration between %s and %s", key, lo, hi)
		return def
	}
	return d
}

func (l *loader) level(key string) slog.Level {
	var lv slog.Level
	v := strings.TrimSpace(l.get(key))
	if v == "" {
		return slog.LevelInfo
	}
	if err := lv.UnmarshalText([]byte(v)); err != nil {
		l.fail("%s must be debug|info|warn|error", key)
		return slog.LevelInfo
	}
	return lv
}

// secret resolves a credential from a variable or from a file. Both set is ambiguous and refused.
func (l *loader) secret(envKey, fileKey string) Secret {
	v, f := l.get(envKey), strings.TrimSpace(l.get(fileKey))
	switch {
	case v != "" && f != "":
		l.fail("set only one of %s and %s", envKey, fileKey)
	case f != "":
		if err := checkSecretFile(f); err != nil {
			l.fail("%s: %v", fileKey, err)
			return Secret{}
		}
		return Secret{&secretSource{path: f}}
	case v != "":
		return Secret{&secretSource{static: strings.TrimSpace(v)}}
	}
	return Secret{}
}

func checkSecretFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return errors.New("cannot read file")
	}
	if !st.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return errors.New("file is accessible to group/others; restrict it to the owner (chmod 600)")
	}
	return nil
}

func (l *loader) pseudonymKey() []byte {
	s := l.secret("AGENT_PSEUDONYM_KEY", "AGENT_PSEUDONYM_KEY_FILE")
	if !s.Set() {
		return nil
	}
	raw := s.Value()
	for _, dec := range []func(string) ([]byte, error){
		hex.DecodeString, base64.StdEncoding.DecodeString, base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString, base64.RawURLEncoding.DecodeString,
	} {
		if b, err := dec(raw); err == nil {
			if len(b) < 32 {
				break
			}
			return b
		}
	}
	l.fail("AGENT_PSEUDONYM_KEY must be at least 32 random bytes encoded as hex or base64")
	return nil
}

func (l *loader) headerAllowlist(key string, def []string) []string {
	v, set := l.get(key), strings.TrimSpace(l.get(key)) != ""
	if !set {
		return def
	}
	var out []string
	for _, h := range strings.Split(v, ",") {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if contract.ForbiddenHeaders[h] {
			l.fail("%s must not contain %q: credentials and cookies are never forwarded", key, h)
			continue
		}
		out = append(out, h)
	}
	return out
}

// checkURL enforces TLS for the SaaS channel. Plain HTTP is accepted only for loopback
// destinations or with an explicit opt-in, because the channel carries a credential.
func (l *loader) checkURL(t *Transport) {
	u, err := url.Parse(t.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		l.fail("transport URL must be an absolute http(s) URL")
		return
	}
	if u.User != nil {
		l.fail("transport URL must not embed credentials")
	}
	if u.Scheme == "http" && !t.AllowInsecure && !isLoopback(u.Hostname()) {
		l.fail("transport URL uses plain http to a non-loopback host; use https or set AGENT_ALLOW_INSECURE_TRANSPORT=true knowingly")
	}
	if u.Scheme == "http" && (t.CAFile != "" || t.ClientCert != "") {
		l.fail("TLS files are configured but the transport URL is http")
	}
	t.URL = strings.TrimRight(u.String(), "/")
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
