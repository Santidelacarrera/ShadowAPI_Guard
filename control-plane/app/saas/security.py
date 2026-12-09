"""Credentials, roles and tenant resolution for the SaaS API.

Three kinds of caller, three kinds of credential:
  * platform operator   -> `X-API-Key` equal to the existing `API_KEY` (creates tenants)
  * tenant user / CI    -> `Authorization: Bearer sat_...` (role viewer | analyst | admin | ci)
  * agent               -> `Authorization: Bearer sak_...` (ingest + policy sync only)

Secrets are random (256 bit) and stored only as SHA-256 digests, so a database leak does not
reveal usable credentials. The tenant is always taken from the credential (or checked against it
for tenant-scoped paths): a request body can never choose its tenant.
"""
import hashlib
import hmac
import secrets
from dataclasses import dataclass

from fastapi import Header, HTTPException, Path
from sqlalchemy import select

from .. import db
from ..config import settings
from . import models, plans

ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}
ROLES = {"viewer", "analyst", "admin", "ci"}


def new_secret(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(32)


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def derive(purpose: str, *parts: str) -> str:
    """Server-derived secret (webhook secrets, policy keys): reproducible, never stored."""
    key = settings.saas_secret_key
    if len(key) < 32:
        raise HTTPException(503, "SAAS_SECRET_KEY is not configured (>= 32 characters required)")
    msg = "\x1f".join((purpose, *parts)).encode()
    return hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()


def webhook_secret(tenant_id: str, epoch: int) -> str:
    return derive("ci-webhook", tenant_id, str(epoch))


def policy_key(tenant_id: str, agent_id: str, epoch: int) -> str:
    return derive("policy-signing", tenant_id, agent_id, str(epoch))


@dataclass(frozen=True)
class TenantCtx:
    tenant_id: str
    role: str          # viewer | analyst | admin | ci
    actor: str         # recorded in the audit log
    plan: str
    platform: bool = False


@dataclass(frozen=True)
class AgentCtx:
    tenant_id: str
    agent_id: str
    plan: str
    key_epoch: int


def _bearer(authorization: str) -> str:
    scheme, _, value = authorization.partition(" ")
    return value.strip() if scheme.lower() == "bearer" else ""


def is_platform_key(x_api_key: str) -> bool:
    return bool(settings.api_key) and bool(x_api_key) and hmac.compare_digest(x_api_key, settings.api_key)


def platform_admin(x_api_key: str = Header(default="")) -> str:
    if not settings.api_key:
        raise HTTPException(503, "platform administration disabled: API_KEY is not configured")
    if not is_platform_key(x_api_key):
        raise HTTPException(401, "invalid or missing X-API-Key")
    return "platform"


def _tenant_row(tenant_id: str) -> dict | None:
    with db.get_engine().connect() as c:
        r = c.execute(select(models.tenants).where(models.tenants.c.id == tenant_id)).first()
    return dict(r._mapping) if r else None


def _oidc_config(tenant: dict) -> dict | None:
    import json
    try:
        return json.loads(tenant.get("settings") or "{}").get("oidc")
    except ValueError:
        return None


def require(min_role: str = "viewer", feature: str | None = None, allow_ci: bool = False):
    """Dependency factory: authenticate for the tenant in the path and check role and plan."""

    def dep(tenant_id: str = Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$"),
            authorization: str = Header(default=""), x_api_key: str = Header(default="")) -> TenantCtx:
        tenant = _tenant_row(tenant_id)
        platform = is_platform_key(x_api_key)
        token = _bearer(authorization)
        role, actor = "", ""
        if platform:
            role, actor = "admin", "platform"
        elif token.startswith("eyJ") and tenant is not None and tenant["status"] == "active":
            # OpenID Connect ID token from the tenant's identity provider (enterprise plan, configured by an admin)
            from . import directory, oidc
            cfg = _oidc_config(tenant)
            if cfg and plans.has_feature(tenant["plan"], "sso"):
                ident = oidc.identify(cfg, token)
                # with SCIM on, the identity must be a provisioned, still-active user: deprovisioning is effective immediately
                if ident:
                    ok, uid = directory.admit(tenant, ident["sub"], ident["email"])
                    eff = directory.effective_role(tenant, uid, ident["role"]) if ok else None
                    if eff:
                        role, actor = eff, ident["actor"]
        elif token.startswith("sas_") and tenant is not None and tenant["status"] == "active" and plans.has_feature(tenant["plan"], "sso"):
            # session issued after a SAML login (stored server-side so it can be revoked)
            from . import directory
            sess = directory.session_for(token, tenant_id)
            if sess and directory.user_still_active(tenant, sess["user_id"]):
                role, actor = directory.effective_role(tenant, sess["user_id"], sess["role"]) or "", sess["actor"]
        elif token.startswith("sat_"):
            with db.get_engine().connect() as c:
                row = c.execute(select(models.api_tokens).where(models.api_tokens.c.token_hash == digest(token))).first()
            # A token only works for its own tenant: a valid token on another tenant's path is a 403, never data.
            if row and row.revoked_at is None and row.tenant_id == tenant_id and row.role in ROLES:
                role, actor = row.role, f"token:{row.label or row.token_hash[:8]}"
        if not role or tenant is None:
            # same answer for "no such tenant" and "not your tenant": do not reveal which tenants exist
            raise HTTPException(401 if not (token or x_api_key) else 403, "unauthorized")
        if tenant["status"] != "active" and not platform:
            raise HTTPException(403, "tenant suspended")
        if role == "ci":
            if not allow_ci:
                raise HTTPException(403, "ci tokens may only publish contracts")
        elif ROLE_RANK[role] < ROLE_RANK[min_role]:
            raise HTTPException(403, f"role {role} cannot perform this action (requires {min_role})")
        if feature and not plans.has_feature(tenant["plan"], feature):
            raise HTTPException(402, f"feature '{feature}' is not included in the {tenant['plan']} plan")
        return TenantCtx(tenant_id, role, actor, tenant["plan"], platform)

    # declared policy, read by tests/test_saas_authz_matrix.py to check every route against it
    dep.authz = {"kind": "tenant", "min_role": min_role, "feature": feature, "allow_ci": allow_ci}  # type: ignore[attr-defined]
    return dep


def agent_auth(authorization: str = Header(default="")) -> AgentCtx:  # noqa: D103
    token = _bearer(authorization)
    if not token.startswith("sak_"):
        raise HTTPException(401, "missing agent credential")
    with db.get_engine().connect() as c:
        row = c.execute(select(models.agents).where(models.agents.c.key_hash == digest(token))).first()
        tenant = None
        if row:
            tenant = c.execute(select(models.tenants).where(models.tenants.c.id == row.tenant_id)).first()
    if not row or row.status != "active" or tenant is None:
        raise HTTPException(401, "invalid agent credential")
    if tenant.status != "active":
        raise HTTPException(403, "tenant suspended")
    return AgentCtx(row.tenant_id, row.agent_id, tenant.plan, row.key_epoch)


platform_admin.authz = {"kind": "platform"}  # type: ignore[attr-defined]
agent_auth.authz = {"kind": "agent"}  # type: ignore[attr-defined]
