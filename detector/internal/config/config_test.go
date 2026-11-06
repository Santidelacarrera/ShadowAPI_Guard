package config

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func env(kv ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

var base = []string{"AGENT_TENANT_ID", "tenant-1", "AGENT_ID", "agent-1"}

func with(extra ...string) func(string) string {
	return env(append(append([]string{}, base...), extra...)...)
}

func mustFail(t *testing.T, g func(string) string, want ...string) {
	t.Helper()
	_, err := Load(g)
	if err == nil {
		t.Fatalf("expected an error containing %v", want)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("error %q does not mention %q", err, w)
		}
	}
}

func TestDefaultsAreSafeAndDocumented(t *testing.T) {
	c, err := Load(with())
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case c.Transport.Kind != TransportLegacy, c.Transport.URL != "http://localhost:8000",
		c.Privacy.CaptureBodies, c.Pipeline.QueueSize != 10000, c.Pipeline.Workers != 2,
		c.Transport.MaxAttempts != 5, c.Mode != "passive", c.Direction != "unknown",
		len(c.Privacy.HeaderAllowlist) != 2, c.Intake.MaxEvents != 5000, c.Transport.AllowInsecure:
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestIdentityIsMandatoryAndValidated(t *testing.T) {
	mustFail(t, env(), "AGENT_TENANT_ID is required", "AGENT_ID is required")
	mustFail(t, env("AGENT_TENANT_ID", "bad tenant", "AGENT_ID", "a"), "AGENT_TENANT_ID is malformed")
	mustFail(t, with("AGENT_SERVICE_NAME", "no/slash"), "AGENT_SERVICE_NAME")
}

func TestAllProblemsReportedAtOnce(t *testing.T) {
	mustFail(t, env("AGENT_WORKERS", "0", "AGENT_QUEUE_SIZE", "x", "AGENT_MODE", "enforce"),
		"AGENT_TENANT_ID", "AGENT_WORKERS", "AGENT_QUEUE_SIZE", "AGENT_MODE")
}

func TestNumericAndDurationBounds(t *testing.T) {
	mustFail(t, with("AGENT_MAX_ATTEMPTS", "0"), "AGENT_MAX_ATTEMPTS")
	mustFail(t, with("AGENT_QUEUE_SIZE", "99999999"), "AGENT_QUEUE_SIZE")
	mustFail(t, with("AGENT_REQUEST_TIMEOUT", "never"), "AGENT_REQUEST_TIMEOUT")
	mustFail(t, with("AGENT_BACKOFF_BASE", "5s", "AGENT_BACKOFF_MAX", "1s"), "AGENT_BACKOFF_MAX")
	c, err := Load(with("AGENT_REQUEST_TIMEOUT", "3s", "AGENT_WORKERS", "4"))
	if err != nil || c.Transport.RequestTO != 3*time.Second || c.Pipeline.Workers != 4 {
		t.Fatalf("%v %+v", err, c)
	}
}

func TestPlainHTTPToRemoteHostRefused(t *testing.T) {
	mustFail(t, with("CONTROL_PLANE_URL", "http://control-plane:8000"), "plain http")
	if _, err := Load(with("CONTROL_PLANE_URL", "http://control-plane:8000", "AGENT_ALLOW_INSECURE_TRANSPORT", "true")); err != nil {
		t.Fatalf("explicit opt-in must work: %v", err)
	}
	for _, u := range []string{"http://localhost:8000", "http://127.0.0.1:9", "http://[::1]:8000", "https://saas.example.com"} {
		if _, err := Load(with("CONTROL_PLANE_URL", u)); err != nil {
			t.Errorf("%s should be accepted: %v", u, err)
		}
	}
	mustFail(t, with("CONTROL_PLANE_URL", "https://user:pw@saas.example.com"), "credentials")
	mustFail(t, with("CONTROL_PLANE_URL", "ftp://x"), "http(s)")
	mustFail(t, with("CONTROL_PLANE_URL", "https://x", "AGENT_TLS_CLIENT_CERT_FILE", "c.pem"), "set together")
}

func TestV1RequiresURLAndCredential(t *testing.T) {
	mustFail(t, with("AGENT_TRANSPORT", "v1"), "AGENT_SAAS_URL", "AGENT_API_KEY")
	c, err := Load(with("AGENT_TRANSPORT", "v1", "AGENT_SAAS_URL", "https://api.example.com/", "AGENT_API_KEY", "s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Transport.URL != "https://api.example.com" || c.Transport.Credential.Value() != "s3cret" {
		t.Fatalf("%+v", c.Transport)
	}
}

func TestSecretsNeverPrinted(t *testing.T) {
	c, err := Load(with("AGENT_API_KEY", "super-secret-value", "AGENT_INTAKE_TOKEN", "tok-value"))
	if err != nil {
		t.Fatal(err)
	}
	s := fmt.Sprintf("%v %+v %s", c.Transport.Credential, c, c.IntakeToken)
	if strings.Contains(s, "super-secret-value") || strings.Contains(s, "tok-value") {
		t.Fatalf("secret printed: %s", s)
	}
}

func TestLegacyAPIKeyFallback(t *testing.T) {
	c, err := Load(with("API_KEY", "legacy-key"))
	if err != nil || c.Transport.Credential.Value() != "legacy-key" {
		t.Fatalf("%v", err)
	}
	c, _ = Load(with("API_KEY", "legacy-key", "AGENT_API_KEY", "new-key"))
	if c.Transport.Credential.Value() != "new-key" {
		t.Fatal("AGENT_API_KEY must take precedence")
	}
}

func TestHeaderAllowlistRefusesCredentials(t *testing.T) {
	mustFail(t, with("AGENT_HEADER_ALLOWLIST", "content-type, Authorization"), "authorization")
	mustFail(t, with("AGENT_HEADER_ALLOWLIST", "cookie"), "cookie")
	c, err := Load(with("AGENT_HEADER_ALLOWLIST", "Content-Type, X-Request-Id"))
	if err != nil || len(c.Privacy.HeaderAllowlist) != 2 || c.Privacy.HeaderAllowlist[1] != "x-request-id" {
		t.Fatalf("%v %v", err, c)
	}
}

func TestPseudonymKey(t *testing.T) {
	good := hex.EncodeToString([]byte(strings.Repeat("k", 32)))
	c, err := Load(with("AGENT_PSEUDONYM_KEY", good))
	if err != nil || len(c.Privacy.PseudonymKey) != 32 {
		t.Fatalf("%v", err)
	}
	mustFail(t, with("AGENT_PSEUDONYM_KEY", hex.EncodeToString([]byte("too-short"))), "at least 32")
	mustFail(t, with("AGENT_PSEUDONYM_KEY", "!!not-encoded!!"), "AGENT_PSEUDONYM_KEY")
	mustFail(t, with("AGENT_PSEUDONYM_KEY", good, "AGENT_PSEUDONYM_KEY_FILE", "x"), "only one")
}

func TestSecretFileRotationAndPermissions(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "key")
	if err := os.WriteFile(f, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(with("AGENT_API_KEY_FILE", f))
	if err != nil {
		t.Fatal(err)
	}
	if c.Transport.Credential.Value() != "first" {
		t.Fatal("file secret not read/trimmed")
	}
	// rotation: after the refresh window the new content is used without a restart
	if err := os.WriteFile(f, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.Transport.Credential.src.mu.Lock()
	c.Transport.Credential.src.read = time.Now().Add(-time.Hour)
	c.Transport.Credential.src.mu.Unlock()
	if c.Transport.Credential.Value() != "second" {
		t.Fatal("rotated secret not picked up")
	}
	mustFail(t, with("AGENT_API_KEY_FILE", filepath.Join(dir, "missing")), "cannot read")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(f, 0o644); err != nil {
			t.Fatal(err)
		}
		mustFail(t, with("AGENT_API_KEY_FILE", f), "chmod 600")
	}
}

func TestBoolParsing(t *testing.T) {
	mustFail(t, with("AGENT_CAPTURE_BODIES", "maybe"), "AGENT_CAPTURE_BODIES")
	c, err := Load(with("AGENT_CAPTURE_BODIES", "true"))
	if err != nil || !c.Privacy.CaptureBodies {
		t.Fatal("opt-in capture not honoured")
	}
}

func TestPolicyClientRequiresV1KeyAndHonestEnforcement(t *testing.T) {
	key := strings.Repeat("ab", 32)
	v1 := []string{"AGENT_TRANSPORT", "v1", "AGENT_SAAS_URL", "https://api.example.com", "AGENT_API_KEY", "k"}
	mustFail(t, with("AGENT_POLICY_ENABLED", "true", "AGENT_POLICY_KEY", key), "AGENT_TRANSPORT=v1")
	mustFail(t, with(append(v1, "AGENT_POLICY_ENABLED", "true")...), "AGENT_POLICY_KEY")
	mustFail(t, with(append(v1, "AGENT_POLICY_ENABLED", "true", "AGENT_POLICY_KEY", "short")...), "shorter than 32")
	c, err := Load(with(append(v1, "AGENT_POLICY_ENABLED", "true", "AGENT_POLICY_KEY", key)...))
	if err != nil || !c.Policy.Enabled || c.Policy.Enforcement || c.Policy.Interval != 30*time.Second {
		t.Fatalf("%v %+v", err, c.Policy)
	}
	// a passive agent cannot be configured as enforcing
	mustFail(t, with(append(v1, "AGENT_POLICY_ENABLED", "true", "AGENT_POLICY_KEY", key, "AGENT_ENFORCEMENT", "true")...), "passive agent cannot enforce")
	mustFail(t, with("AGENT_ENFORCEMENT", "true", "AGENT_MODE", "proxy"), "AGENT_POLICY_ENABLED=true")
	c, err = Load(with(append(v1, "AGENT_POLICY_ENABLED", "true", "AGENT_POLICY_KEY", key, "AGENT_ENFORCEMENT", "true", "AGENT_MODE", "proxy")...))
	if err != nil || !c.Policy.Enforcement {
		t.Fatalf("proxy + policies + enforcement must be accepted: %v", err)
	}
	if strings.Contains(fmt.Sprintf("%+v", c.Policy), key) {
		t.Fatal("policy key printed")
	}
}

func TestInlineProxyIsExplicitAndConsistent(t *testing.T) {
	proxy := []string{"AGENT_MODE", "proxy", "AGENT_PROXY_LISTEN", ":8082", "AGENT_PROXY_UPSTREAM", "http://orders:8080"}
	c, err := Load(with(proxy...))
	if err != nil || c.Proxy.Listen != ":8082" || c.Proxy.Upstream != "http://orders:8080" || c.Proxy.MaxBodyBytes != 1<<20 {
		t.Fatalf("%v %+v", err, c.Proxy)
	}
	// never an implicit proxy: a passive agent cannot be given a proxy listener
	mustFail(t, with("AGENT_PROXY_LISTEN", ":8082", "AGENT_PROXY_UPSTREAM", "http://orders:8080"), "AGENT_MODE=proxy")
	mustFail(t, with("AGENT_MODE", "proxy", "AGENT_PROXY_LISTEN", ":8082"), "AGENT_PROXY_UPSTREAM")
	mustFail(t, with("AGENT_MODE", "proxy", "AGENT_PROXY_LISTEN", ":8082", "AGENT_PROXY_UPSTREAM", "http://u:p@orders"), "without credentials")
	mustFail(t, with("AGENT_MODE", "proxy", "AGENT_PROXY_LISTEN", ":8082", "AGENT_PROXY_UPSTREAM", "ftp://orders"), "http(s)")
	mustFail(t, with("AGENT_MODE", "proxy", "AGENT_PROXY_LISTEN", ":8081", "AGENT_PROXY_UPSTREAM", "http://orders"), "must differ from LISTEN_ADDR")
	mustFail(t, with("AGENT_PROXY_UPSTREAM", "http://orders"), "AGENT_PROXY_LISTEN is not")
	mustFail(t, with(append(proxy, "AGENT_PROXY_MAX_BODY_BYTES", "10")...), "AGENT_PROXY_MAX_BODY_BYTES")
}

func TestSpoolConfiguration(t *testing.T) {
	c, err := Load(with())
	if err != nil || c.Spool.Dir != "" {
		t.Fatalf("the spool is off by default: %v", err)
	}
	c, err = Load(with("AGENT_SPOOL_DIR", "/var/lib/shadowapi", "AGENT_SPOOL_MAX_MB", "64", "AGENT_SPOOL_MAX_AGE", "6h"))
	if err != nil || c.Spool.MaxBytes != 64<<20 || c.Spool.MaxAge != 6*time.Hour || c.Spool.ReplayInterval != 15*time.Second {
		t.Fatalf("%v %+v", err, c.Spool)
	}
	mustFail(t, with("AGENT_SPOOL_MAX_MB", "0"), "AGENT_SPOOL_MAX_MB")
	mustFail(t, with("AGENT_SPOOL_MAX_AGE", "10s"), "AGENT_SPOOL_MAX_AGE")
	mustFail(t, with("AGENT_SPOOL_REPLAY_INTERVAL", "never"), "AGENT_SPOOL_REPLAY_INTERVAL")
}
