"""Tenant-scoped tables of the SaaS. They live on the same metadata as the legacy tables, so
`db.init_db()` creates and migrates them. Every table carries `tenant_id` as part of its key
and every query in app/saas filters by the tenant resolved from the credential, never from a
request payload."""
from sqlalchemy import (BigInteger, Boolean, Column, DateTime, Index, Integer, String, Table, Text)

from ..db import metadata

TS = DateTime(timezone=True)

tenants = Table(
    "saas_tenants", metadata,
    Column("id", String(64), primary_key=True),
    Column("name", String(200), nullable=False),
    Column("plan", String(32), nullable=False, server_default="growth"),
    Column("status", String(16), nullable=False, server_default="active"),  # active | suspended
    Column("created_at", TS, nullable=False),
    Column("webhook_epoch", Integer, nullable=False, server_default="1"),   # bump to rotate the CI webhook secret
    Column("slack_webhook_url", Text, nullable=True),
    Column("settings", Text, nullable=False, server_default="{}"),
)

agents = Table(
    "saas_agents", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("agent_id", String(128), primary_key=True),
    Column("key_hash", String(64), nullable=False, index=True),
    Column("key_epoch", Integer, nullable=False, server_default="1"),       # bump to rotate the derived policy key
    Column("status", String(16), nullable=False, server_default="active"),  # active | revoked
    Column("created_at", TS, nullable=False),
    Column("last_seen", TS, nullable=True),
    Column("agent_version", String(64), nullable=True),
    Column("mode", String(16), nullable=True),                              # last reported observation_mode
)

api_tokens = Table(
    "saas_api_tokens", metadata,
    Column("token_hash", String(64), primary_key=True),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("role", String(16), nullable=False),                             # viewer | analyst | admin | ci
    Column("label", String(128), nullable=False, server_default=""),
    Column("created_at", TS, nullable=False),
    Column("revoked_at", TS, nullable=True),
    Column("last_used", TS, nullable=True),
)

batches = Table(
    "saas_batches", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("batch_id", String(36), primary_key=True),
    Column("agent_id", String(128), nullable=False),
    Column("received", Integer, nullable=False),
    Column("accepted", Integer, nullable=False),
    Column("rejected", Integer, nullable=False),
    Column("received_at", TS, nullable=False),
)

events = Table(
    "saas_events", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("event_id", String(36), primary_key=True),
    Column("agent_id", String(128), nullable=False),
    Column("batch_id", String(36), nullable=False),
    Column("observed_at", TS, nullable=False),
    Column("service", String(128), nullable=False, server_default=""),
    Column("method", String(16), nullable=False),
    Column("route", String(2048), nullable=False),
    Column("status", Integer, nullable=True),
    Column("principal_ref", String(32), nullable=True),
    Column("payload", Text, nullable=False),
    Index("ix_saas_events_time", "tenant_id", "observed_at"),
    Index("ix_saas_events_principal", "tenant_id", "principal_ref", "observed_at"),
)

inventory = Table(
    "saas_inventory", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("service", String(128), primary_key=True),
    Column("method", String(16), primary_key=True),
    Column("route", String(512), primary_key=True),
    Column("hits", BigInteger, nullable=False),
    Column("first_seen", TS, nullable=False),
    Column("last_seen", TS, nullable=False),
    Column("statuses", Text, nullable=False, server_default="{}"),          # {"200": n}
    Column("hosts", Text, nullable=False, server_default="[]"),
    Column("query_keys", Text, nullable=False, server_default="[]"),
    Column("sources", Text, nullable=False, server_default="[]"),
)

inferred = Table(
    "saas_inferred_schemas", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("service", String(128), primary_key=True),
    Column("method", String(16), primary_key=True),
    Column("route", String(512), primary_key=True),
    Column("direction", String(8), primary_key=True),                       # request | response
    Column("schema", Text, nullable=False),
    Column("samples", BigInteger, nullable=False),
    Column("updated_at", TS, nullable=False),
)

contracts = Table(
    "saas_contracts", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("contract_id", String(36), primary_key=True),
    Column("service", String(128), nullable=False),
    Column("version", String(64), nullable=False),
    Column("source_ref", String(256), nullable=False, server_default=""),    # commit sha / pipeline url
    Column("sha256", String(64), nullable=False),
    Column("created_at", TS, nullable=False),
    Column("created_by", String(128), nullable=False, server_default=""),
    Column("spec", Text, nullable=False),
    Column("active", Boolean, nullable=False, server_default="1"),
    Index("ix_saas_contracts_svc", "tenant_id", "service", "active"),
)

contract_ops = Table(
    "saas_contract_ops", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("contract_id", String(36), primary_key=True),
    Column("method", String(16), primary_key=True),
    Column("route", String(512), primary_key=True),                         # normalised: every {param} -> {id}
    Column("raw_path", String(512), nullable=False),
    Column("req_schema", Text, nullable=True),
    Column("resp_schema", Text, nullable=True),
    Column("query_params", Text, nullable=False, server_default="[]"),
    Column("statuses", Text, nullable=False, server_default="[]"),
)

accepted = Table(
    "saas_accepted", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("method", String(16), primary_key=True),                         # "*" = any
    Column("route", String(512), primary_key=True),
    Column("reason", Text, nullable=False, server_default=""),
    Column("created_at", TS, nullable=False),
)

drift_findings = Table(
    "saas_drift_findings", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("tenant_id", String(64), nullable=False),
    Column("contract_id", String(36), nullable=False),
    Column("service", String(128), nullable=False),
    Column("kind", String(40), nullable=False),
    Column("severity", String(16), nullable=False),
    Column("method", String(16), nullable=False),
    Column("route", String(512), nullable=False),
    Column("field", String(512), nullable=False, server_default=""),
    Column("detail", Text, nullable=False, server_default="{}"),
    Column("breaking", Boolean, nullable=False, server_default="0"),
    Column("sensitive", Boolean, nullable=False, server_default="0"),
    Column("first_seen", TS, nullable=False),
    Column("last_seen", TS, nullable=False),
    Column("occurrences", Integer, nullable=False, server_default="1"),
    Column("status", String(16), nullable=False, server_default="open"),     # open | resolved | accepted
    Index("ux_saas_drift_key", "tenant_id", "contract_id", "kind", "method", "route", "field", unique=True),
)

principal_objects = Table(
    "saas_principal_objects", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("principal_ref", String(32), primary_key=True),
    Column("route", String(512), primary_key=True),
    Column("object_ref", String(32), primary_key=True),
    Column("first_seen", TS, nullable=False),
    Column("last_seen", TS, nullable=False),
    Column("hits", Integer, nullable=False),
    Column("ok_hits", Integer, nullable=False),
    Column("denied_hits", Integer, nullable=False),
    Index("ix_saas_objects_obj", "tenant_id", "route", "object_ref"),
)

incidents = Table(
    "saas_bola_incidents", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("tenant_id", String(64), nullable=False),
    Column("principal_ref", String(32), nullable=False),
    Column("route", String(512), nullable=False),
    Column("level", String(16), nullable=False),         # indication | evidence | confirmed
    Column("score", Integer, nullable=False),
    Column("signals", Text, nullable=False, server_default="{}"),
    Column("first_seen", TS, nullable=False),
    Column("last_seen", TS, nullable=False),
    Column("events", Integer, nullable=False, server_default="0"),
    Column("status", String(16), nullable=False, server_default="open"),     # open | dismissed | confirmed
    Column("decided_by", String(128), nullable=True),
    Column("mitigation_policy_id", String(36), nullable=True),
    Index("ux_saas_incident_key", "tenant_id", "principal_ref", "route", unique=True),
)

classification = Table(
    "saas_data_classification", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("method", String(16), primary_key=True),
    Column("route", String(512), primary_key=True),
    Column("direction", String(8), primary_key=True),
    Column("field", String(512), primary_key=True),
    Column("category", String(32), primary_key=True),
    Column("source", String(16), nullable=False),        # marker | name
    Column("first_seen", TS, nullable=False),
    Column("last_seen", TS, nullable=False),
)

policies = Table(
    "saas_policies", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("policy_id", String(36), primary_key=True),
    Column("version", Integer, primary_key=True),
    Column("kind", String(24), nullable=False),          # block_route | block_principal | rate_limit | mask_field
    Column("mode", String(16), nullable=False),          # monitor | enforce
    Column("spec", Text, nullable=False),
    Column("targets", Text, nullable=False, server_default='["*"]'),
    Column("status", String(16), nullable=False),        # draft | published | revoked
    Column("created_by", String(128), nullable=False),
    Column("created_at", TS, nullable=False),
    Column("published_at", TS, nullable=True),
    Column("not_before", TS, nullable=True),
    Column("expires_at", TS, nullable=True),
    Column("revoked_at", TS, nullable=True),
    Column("reason", Text, nullable=False, server_default=""),
    Column("origin_incident", Integer, nullable=True),
)

policy_status = Table(
    "saas_policy_status", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("agent_id", String(128), primary_key=True),
    Column("policy_id", String(36), primary_key=True),
    Column("version", Integer, primary_key=True),
    Column("state", String(16), nullable=False),         # received | applied | rejected | unsupported
    Column("enforced", Boolean, nullable=False, server_default="0"),
    Column("detail", Text, nullable=False, server_default=""),
    Column("reported_at", TS, nullable=False),
)

audit_log = Table(
    "saas_audit_log", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("tenant_id", String(64), nullable=True, index=True),
    Column("actor", String(160), nullable=False),
    Column("action", String(64), nullable=False),
    Column("target", String(256), nullable=False, server_default=""),
    Column("detail", Text, nullable=False, server_default="{}"),
    Column("ts", TS, nullable=False),
)

usage = Table(
    "saas_usage", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("period", String(7), primary_key=True),       # YYYY-MM
    Column("events", BigInteger, nullable=False),
)

hourly = Table(
    "saas_hourly", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("hour", TS, primary_key=True),                # start of the hour, UTC
    Column("events", BigInteger, nullable=False),
    Column("errors", BigInteger, nullable=False),        # responses with status >= 400
)

pending = Table(
    "saas_pending", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("tenant_id", String(64), nullable=False),
    Column("event_id", String(36), nullable=False),
    Column("batch_id", String(36), nullable=False, server_default=""),   # derivation keeps the original batch granularity
    Column("obs", Text, nullable=False),                  # already server-redacted; deleted once processed
    Column("attempts", Integer, nullable=False, server_default="0"),
    Column("created_at", TS, nullable=False),
    Index("ix_saas_pending_tenant", "tenant_id", "id"),
)

# ---- directory (SCIM) and SAML session state ---------------------------------------------------------------------------

sso_users = Table(
    "saas_sso_users", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("user_id", String(36), primary_key=True),
    Column("user_name", String(256), nullable=False),            # lower-cased login (normally the e-mail)
    Column("external_id", String(256), nullable=True),           # the IdP's own identifier (SCIM externalId)
    Column("subject", String(256), nullable=True),               # OIDC `sub` / SAML NameID, bound at first login
    Column("display_name", String(256), nullable=False, server_default=""),
    Column("active", Boolean, nullable=False, server_default="1"),
    Column("created_at", TS, nullable=False),
    Column("updated_at", TS, nullable=False),
    Column("last_login", TS, nullable=True),
    Index("ux_saas_sso_users_name", "tenant_id", "user_name", unique=True),
    Index("ix_saas_sso_users_ext", "tenant_id", "external_id"),
)

sso_sessions = Table(
    "saas_sso_sessions", metadata,
    Column("token_hash", String(64), primary_key=True),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("user_id", String(36), nullable=True),
    Column("role", String(16), nullable=False),
    Column("actor", String(160), nullable=False),
    Column("subject", String(256), nullable=True),               # SAML NameID, so a LogoutRequest can find the sessions to end
    Column("created_at", TS, nullable=False),
    Column("expires_at", TS, nullable=False),
    Column("revoked_at", TS, nullable=True),
)

saml_requests = Table(
    "saas_saml_requests", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("request_id", String(64), primary_key=True),
    Column("created_at", TS, nullable=False),
    Column("expires_at", TS, nullable=False),
)

saml_assertions = Table(
    "saas_saml_assertions", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("assertion_id", String(128), primary_key=True),
    Column("expires_at", TS, nullable=False),
)

sso_groups = Table(
    "saas_sso_groups", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("group_id", String(36), primary_key=True),
    Column("display_name", String(256), nullable=False),
    Column("external_id", String(256), nullable=True),
    Column("created_at", TS, nullable=False),
    Column("updated_at", TS, nullable=False),
    Index("ux_saas_sso_groups_name", "tenant_id", "display_name", unique=True),
)

sso_group_members = Table(
    "saas_sso_group_members", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("group_id", String(36), primary_key=True),
    Column("user_id", String(36), primary_key=True),
    Index("ix_saas_sso_group_members_user", "tenant_id", "user_id"),
)

