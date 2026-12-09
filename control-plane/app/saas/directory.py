"""Tenant user directory (SCIM 2.0 provisioning) and SSO session store.

Why it exists: OIDC ID tokens are stateless and SAML assertions are one-shot, so without a directory, removing a person at
the identity provider only takes effect when their token expires. When a tenant turns SCIM on, SSO stops being
"just-in-time": a login is admitted only for a user the IdP has provisioned AND that is still `active`. The check runs on
EVERY request, so a deprovision (SCIM `active=false` or DELETE) is effective on the next call, and the SAML sessions this
service issued are revoked in the same transaction.

Identity binding: the SCIM `userName` (e-mail/UPN) is matched case-insensitively. The first successful login pins the IdP's
subject (OIDC `sub`, SAML NameID) to the user; afterwards a different subject presenting the same e-mail is refused, so an
e-mail address re-assigned to someone else at the IdP does not inherit the previous holder's access.
"""
import hmac
import secrets
import uuid
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select, update

from .. import db
from . import models
from .security import ROLE_RANK, digest, new_secret
from .store import jloads, utcnow

MAX_USERS_PER_TENANT = 50_000
SESSION_DEFAULT_HOURS = 8
MAX_PENDING_SAML_REQUESTS = 2000


def norm_name(s: str) -> str:
    return s.strip().lower()


# ---- SCIM bearer token (stored as a digest in the tenant settings; rotating replaces it) ---------------------------------

def scim_state(tenant: dict | None) -> dict:
    return jloads((tenant or {}).get("settings"), {}).get("scim") or {}


def scim_enabled(tenant: dict | None) -> bool:
    return bool(scim_state(tenant).get("enabled"))


def new_scim_token() -> tuple[str, str]:
    token = new_secret("scim_")
    return token, digest(token)


def scim_token_ok(tenant: dict | None, presented: str) -> bool:
    st = scim_state(tenant)
    if not st.get("enabled") or not st.get("token_hash") or not presented.startswith("scim_"):
        return False
    return hmac.compare_digest(digest(presented), st["token_hash"])


def group_roles(tenant: dict | None) -> dict[str, str]:
    """SCIM group display name -> role. Empty means SCIM groups do not decide roles (the IdP claim / attribute does)."""
    return scim_state(tenant).get("group_roles") or {}


# ---- users ---------------------------------------------------------------------------------------------------------------

def _row(r) -> dict:
    return dict(r._mapping)


def find_by_name(conn, tenant_id: str, user_name: str) -> dict | None:
    r = conn.execute(select(models.sso_users).where(models.sso_users.c.tenant_id == tenant_id,
                                                    models.sso_users.c.user_name == norm_name(user_name))).first()
    return _row(r) if r else None


def find_by_id(conn, tenant_id: str, user_id: str) -> dict | None:
    r = conn.execute(select(models.sso_users).where(models.sso_users.c.tenant_id == tenant_id,
                                                    models.sso_users.c.user_id == user_id)).first()
    return _row(r) if r else None


def revoke_user_sessions(conn, tenant_id: str, user_id: str) -> int:
    return conn.execute(update(models.sso_sessions).where(
        models.sso_sessions.c.tenant_id == tenant_id, models.sso_sessions.c.user_id == user_id,
        models.sso_sessions.c.revoked_at.is_(None)).values(revoked_at=utcnow())).rowcount


def revoke_all_sessions(tenant_id: str) -> int:
    with db.get_engine().begin() as c:
        return c.execute(update(models.sso_sessions).where(
            models.sso_sessions.c.tenant_id == tenant_id, models.sso_sessions.c.revoked_at.is_(None)).values(revoked_at=utcnow())).rowcount


def create_user(conn, tenant_id: str, user_name: str, external_id: str | None, display_name: str, active: bool) -> dict:
    now = utcnow()
    row = {"tenant_id": tenant_id, "user_id": str(uuid.uuid4()), "user_name": norm_name(user_name), "external_id": external_id,
           "subject": None, "display_name": display_name[:256], "active": active, "created_at": now, "updated_at": now, "last_login": None}
    conn.execute(models.sso_users.insert().values(**row))
    return row


def count_users(conn, tenant_id: str) -> int:
    return conn.execute(select(func.count()).select_from(models.sso_users).where(models.sso_users.c.tenant_id == tenant_id)).scalar() or 0


# ---- admission: called on every SSO-authenticated request ----------------------------------------------------------------

def admit(tenant: dict, subject: str, email: str | None, *, record_login: bool = True) -> tuple[bool, str | None]:
    """Decide whether an authenticated SSO identity may act. Returns (allowed, user_id).

    Without SCIM everybody the IdP authenticates and maps to a role is admitted (just-in-time, the pre-SCIM behaviour).
    With SCIM the user must exist, be active, and match the pinned subject."""
    if not scim_enabled(tenant):
        return True, None
    tid = tenant["id"]
    with db.get_engine().begin() as c:
        user = find_by_name(c, tid, email) if email else None
        if user is None:
            r = c.execute(select(models.sso_users).where(models.sso_users.c.tenant_id == tid,
                                                         models.sso_users.c.external_id == subject)).first()
            user = _row(r) if r else None
        if user is None or not user["active"]:
            return False, None
        if user["subject"] and user["subject"] != subject:
            return False, None
        if not user["subject"]:
            # pin atomically: a concurrent login with another subject must not also succeed
            n = c.execute(update(models.sso_users).where(models.sso_users.c.tenant_id == tid, models.sso_users.c.user_id == user["user_id"],
                                                         models.sso_users.c.subject.is_(None)).values(subject=subject)).rowcount
            if not n:
                again = find_by_id(c, tid, user["user_id"])
                if not again or again["subject"] != subject or not again["active"]:
                    return False, None
        if record_login:
            c.execute(update(models.sso_users).where(models.sso_users.c.tenant_id == tid, models.sso_users.c.user_id == user["user_id"])
                      .values(last_login=utcnow()))
        return True, user["user_id"]


def effective_role(tenant: dict, user_id: str | None, claimed: str | None) -> str | None:
    """The role a request runs with.

    Without SCIM group roles the role is whatever the IdP claim/attribute mapped to. With them, SCIM groups are the single source
    of truth: the highest role among the user's groups that are in the map, and NOTHING if there is none (the claim cannot
    add privileges). A change of group membership therefore takes effect on the next request, for OIDC and for SAML sessions."""
    mapping = group_roles(tenant)
    if not mapping:
        return claimed
    if not user_id:
        return None
    with db.get_engine().connect() as c:
        names = [r.display_name for r in c.execute(
            select(models.sso_groups.c.display_name).join(
                models.sso_group_members, (models.sso_group_members.c.tenant_id == models.sso_groups.c.tenant_id)
                & (models.sso_group_members.c.group_id == models.sso_groups.c.group_id))
            .where(models.sso_group_members.c.tenant_id == tenant["id"], models.sso_group_members.c.user_id == user_id))]
    roles = [mapping[n] for n in names if n in mapping]
    return max(roles, key=lambda r: ROLE_RANK[r]) if roles else None


def user_still_active(tenant: dict, user_id: str | None) -> bool:
    """For stored sessions: with SCIM on, the session dies with the user."""
    if not scim_enabled(tenant):
        return True
    if not user_id:
        return False
    with db.get_engine().connect() as c:
        u = find_by_id(c, tenant["id"], user_id)
    return bool(u and u["active"])


# ---- sessions issued after a SAML login -----------------------------------------------------------------------------------

def issue_session(tenant_id: str, user_id: str | None, role: str, actor: str, ttl: timedelta, hard_stop: datetime | None = None,
                  subject: str | None = None) -> tuple[str, datetime]:
    token = "sas_" + secrets.token_urlsafe(32)
    now = utcnow()
    expires = now + ttl
    if hard_stop is not None and hard_stop < expires:
        expires = hard_stop
    with db.get_engine().begin() as c:
        c.execute(delete(models.sso_sessions).where(models.sso_sessions.c.tenant_id == tenant_id, models.sso_sessions.c.expires_at < now - timedelta(days=1)))
        c.execute(models.sso_sessions.insert().values(token_hash=digest(token), tenant_id=tenant_id, user_id=user_id, role=role,
                                                      actor=actor[:160], subject=(subject or None) and subject[:256],
                                                      created_at=now, expires_at=expires))
    return token, expires


def session_for(token: str, tenant_id: str) -> dict | None:
    with db.get_engine().connect() as c:
        r = c.execute(select(models.sso_sessions).where(models.sso_sessions.c.token_hash == digest(token))).first()
    if not r or r.tenant_id != tenant_id or r.revoked_at is not None:
        return None
    exp = r.expires_at if r.expires_at.tzinfo else r.expires_at.replace(tzinfo=utcnow().tzinfo)
    if exp <= utcnow():
        return None
    return _row(r)


def revoke_subject_sessions(tenant_id: str, subject: str) -> int:
    """End every live session of a SAML subject (IdP-initiated single logout)."""
    with db.get_engine().begin() as c:
        return c.execute(update(models.sso_sessions).where(
            models.sso_sessions.c.tenant_id == tenant_id, models.sso_sessions.c.subject == subject,
            models.sso_sessions.c.revoked_at.is_(None)).values(revoked_at=utcnow())).rowcount


def session_subject(token: str) -> str | None:
    with db.get_engine().connect() as c:
        r = c.execute(select(models.sso_sessions.c.subject).where(models.sso_sessions.c.token_hash == digest(token))).first()
    return r.subject if r else None


def revoke_session(token: str) -> bool:
    with db.get_engine().begin() as c:
        return bool(c.execute(update(models.sso_sessions).where(models.sso_sessions.c.token_hash == digest(token),
                                                                 models.sso_sessions.c.revoked_at.is_(None)).values(revoked_at=utcnow())).rowcount)


# ---- SAML request / assertion bookkeeping ---------------------------------------------------------------------------------

def remember_request(tenant_id: str, request_id: str, ttl: timedelta = timedelta(minutes=10)) -> bool:
    now = utcnow()
    with db.get_engine().begin() as c:
        c.execute(delete(models.saml_requests).where(models.saml_requests.c.expires_at < now))
        pending = c.execute(select(func.count()).select_from(models.saml_requests).where(models.saml_requests.c.tenant_id == tenant_id)).scalar() or 0
        if pending >= MAX_PENDING_SAML_REQUESTS:
            return False
        c.execute(models.saml_requests.insert().values(tenant_id=tenant_id, request_id=request_id, created_at=now, expires_at=now + ttl))
    return True


def consume_request(tenant_id: str, request_id: str) -> bool:
    """Atomic one-shot: only the first presentation of a response to this AuthnRequest wins."""
    with db.get_engine().begin() as c:
        return bool(c.execute(delete(models.saml_requests).where(
            models.saml_requests.c.tenant_id == tenant_id, models.saml_requests.c.request_id == request_id,
            models.saml_requests.c.expires_at > utcnow())).rowcount)


def remember_assertion(tenant_id: str, assertion_id: str, expires_at: datetime) -> bool:
    """False if this assertion id was already used (replay)."""
    from sqlalchemy.exc import IntegrityError
    now = utcnow()
    try:
        with db.get_engine().begin() as c:
            c.execute(delete(models.saml_assertions).where(models.saml_assertions.c.expires_at < now))
            c.execute(models.saml_assertions.insert().values(tenant_id=tenant_id, assertion_id=assertion_id[:128], expires_at=expires_at))
    except IntegrityError:
        return False
    return True


def purge_expired() -> int:
    now = utcnow()
    with db.get_engine().begin() as c:
        n = c.execute(delete(models.saml_requests).where(models.saml_requests.c.expires_at < now)).rowcount
        n += c.execute(delete(models.saml_assertions).where(models.saml_assertions.c.expires_at < now)).rowcount
        n += c.execute(delete(models.sso_sessions).where(models.sso_sessions.c.expires_at < now - timedelta(days=1))).rowcount
    return n

