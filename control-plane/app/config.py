import os


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


class Settings:
    """Read lazily from the environment so tests can override variables."""

    @property
    def database_url(self) -> str:
        return _env("DATABASE_URL", "sqlite+pysqlite:///./shadowapi.db")

    @property
    def clickhouse_url(self) -> str:
        return _env("CLICKHOUSE_URL", "http://localhost:8123")

    @property
    def clickhouse_user(self) -> str:
        return _env("CLICKHOUSE_USER", "default")

    @property
    def clickhouse_password(self) -> str:
        return _env("CLICKHOUSE_PASSWORD", "")

    @property
    def clickhouse_ttl_days(self) -> int:
        """Retention for stored events (0 = keep forever)."""
        return int(_env("CLICKHOUSE_TTL_DAYS", "90"))

    @property
    def retention_days(self) -> int:
        """Alerts/findings not seen for this many days are pruned from PostgreSQL (0 = keep)."""
        return int(_env("RETENTION_DAYS", "180"))

    @property
    def api_key(self) -> str:
        """If set, every request must carry it in X-API-Key."""
        return _env("API_KEY")

    @property
    def waf_url(self) -> str:
        return _env("WAF_URL")

    @property
    def waf_api_key(self) -> str:
        return _env("WAF_API_KEY") or self.api_key

    @property
    def waf_shadow_policy(self) -> str:
        """monitor | block: what to do with shadow endpoints."""
        return _env("WAF_SHADOW_POLICY", "monitor")

    @property
    def redteam_allowed_hosts(self) -> set[str]:
        return {h.strip() for h in _env("REDTEAM_ALLOWED_HOSTS").split(",") if h.strip()}

    # ---- multi-tenant SaaS (app/saas) ---------------------------------------------------------------------------

    @property
    def saas_secret_key(self) -> str:
        """Server-side secret from which webhook secrets and per-agent policy keys are derived (>= 32 chars)."""
        return _env("SAAS_SECRET_KEY")

    @property
    def event_retention_days(self) -> int:
        """Retention for stored v1 events (0 = keep forever)."""
        return int(_env("EVENT_RETENTION_DAYS", "30"))

    @property
    def agent_ts_window(self) -> int:
        """Accepted clock skew (seconds) for X-ShadowAPI-Timestamp: bounds replay of captured requests."""
        return int(_env("AGENT_TS_WINDOW_SECONDS", "300"))

    @property
    def v1_max_body_bytes(self) -> int:
        return int(_env("V1_MAX_BODY_BYTES", str(10 * 1024 * 1024)))

    @property
    def v1_max_events(self) -> int:
        return int(_env("V1_MAX_EVENTS", "5000"))

    @property
    def analysis_mode(self) -> str:
        """sync: derive inside the ingest transaction (default). async: queue and let the worker derive."""
        return "async" if _env("ANALYSIS_MODE", "sync").lower() == "async" else "sync"

    @property
    def analysis_interval(self) -> float:
        return float(_env("ANALYSIS_INTERVAL_SECONDS", "0.5"))

    @property
    def oidc_allow_insecure_loopback(self) -> bool:
        """DEVELOPMENT ONLY: accept http://localhost / 127.0.0.1 identity providers (a local mock IdP). Off by default."""
        return _env("OIDC_ALLOW_INSECURE_LOOPBACK", "").lower() in ("1", "true", "yes")

    @property
    def sso_session_hours(self) -> int:
        """Lifetime of sessions issued after a SAML login (1 to 168 hours)."""
        return int(_env("SSO_SESSION_HOURS", "8"))

    @property
    def v1_agent_rate(self) -> float:
        """Batches per second allowed per agent (0 disables)."""
        return float(_env("V1_AGENT_RATE_LIMIT", "50"))


settings = Settings()
