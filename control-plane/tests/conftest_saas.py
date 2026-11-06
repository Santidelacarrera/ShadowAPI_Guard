"""Fixtures for the SaaS tests (imported by tests/conftest.py via pytest_plugins)."""
import pytest

from saas_util import SECRET_KEY, Tenant


@pytest.fixture()
def saas_env(monkeypatch):
    monkeypatch.setenv("API_KEY", "platform-key")
    monkeypatch.setenv("SAAS_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("V1_AGENT_RATE_LIMIT", "0")
    from app import notify
    from app.saas import ingest_v1, notifier
    ingest_v1.reset_limits()
    notifier.reset()
    notify.reset()
    yield
    notify._sender = None


@pytest.fixture()
def acme(client, saas_env):
    """Enterprise tenant."""
    return Tenant(client, "acme", "enterprise")


@pytest.fixture()
def globex(client, saas_env):
    """Growth tenant."""
    return Tenant(client, "globex", "growth")
