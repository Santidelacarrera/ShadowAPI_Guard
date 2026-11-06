"""Phase 8: versioned, signed, revocable mitigation policies distributed to agents.

Design rules (PRD 4.2 / 5.1):
  * a policy is data for an *enforcement point*; publishing it never claims traffic was blocked.
    Each agent acknowledges with `enforced` = whether it actually has an inline path to apply it.
    A passive agent acknowledges `enforced=false` and the API reports it as "not enforceable".
  * policies are immutable per version; changes create a new version (rollback = new version
    carrying an older spec). Agents ignore versions lower than the one they hold (anti-rollback).
  * every policy has an expiry (default 24 h, max 30 days), can be revoked, and every state
    change is written to the audit log.
  * the envelope sent to an agent is signed with a key derived for that tenant+agent
    (HMAC-SHA256 over the exact bytes of the policy spec), so a compromised transport cannot
    inject or alter rules.
"""
import hashlib
import hmac
import json
import re
import uuid
from datetime import datetime, timedelta

from sqlalchemy import select, update

from .. import db
from . import models, security
from .store import as_utc, audit, iso, jloads, upsert_replace, utcnow

KINDS = {"block_route", "block_principal", "rate_limit", "mask_field"}
MODES = {"monitor", "enforce"}
MAX_TTL = timedelta(days=30)
DEFAULT_TTL = timedelta(hours=24)
_REF = re.compile(r"^[0-9a-f]{32}$")
_METHOD = re.compile(r"^(\*|[A-Z]{3,10})$")


class PolicyError(ValueError):
    pass


def _route(v: object) -> str:
    if not isinstance(v, str) or not v.startswith("/") or len(v) > 512 or re.search(r"[?#\s]", v):
        raise PolicyError("route must be an absolute templated path (e.g. /users/{id})")
    return v


def _method(v: object) -> str:
    if not isinstance(v, str) or not _METHOD.match(v):
        raise PolicyError("method must be an upper-case HTTP verb or '*'")
    return v


def validate_spec(kind: str, spec: dict) -> dict:
    if kind not in KINDS:
        raise PolicyError(f"unknown policy kind {kind!r}")
    if not isinstance(spec, dict):
        raise PolicyError("spec must be an object")
    allowed: dict[str, set[str]] = {"block_route": {"method", "route"}, "block_principal": {"principal_ref", "route"},
                                    "rate_limit": {"method", "route", "limit_per_minute", "principal_ref"},
                                    "mask_field": {"method", "route", "direction", "fields"}}
    extra = set(spec) - allowed[kind]
    if extra:
        raise PolicyError(f"unexpected spec fields: {sorted(extra)}")
    out: dict = {}
    if kind == "block_route":
        out = {"method": _method(spec.get("method", "*")), "route": _route(spec.get("route"))}
    elif kind == "block_principal":
        if not isinstance(spec.get("principal_ref"), str) or not _REF.match(spec["principal_ref"]):
            raise PolicyError("principal_ref must be a 128-bit hex pseudonym")
        out = {"principal_ref": spec["principal_ref"]}
        if spec.get("route"):
            out["route"] = _route(spec["route"])
    elif kind == "rate_limit":
        n = spec.get("limit_per_minute")
        if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= 100_000:
            raise PolicyError("limit_per_minute must be an integer in 1..100000")
        out = {"method": _method(spec.get("method", "*")), "route": _route(spec.get("route")), "limit_per_minute": n}
        if spec.get("principal_ref"):
            if not isinstance(spec["principal_ref"], str) or not _REF.match(spec["principal_ref"]):
                raise PolicyError("principal_ref must be a 128-bit hex pseudonym")
            out["principal_ref"] = spec["principal_ref"]
    elif kind == "mask_field":
        fields = spec.get("fields")
        if not isinstance(fields, list) or not 1 <= len(fields) <= 50 or not all(isinstance(f, str) and re.match(r"^[A-Za-z0-9_.\[\]-]{1,200}$", f) for f in fields):
            raise PolicyError("fields must be 1..50 dotted field paths")
        out = {"method": _method(spec.get("method", "*")), "route": _route(spec.get("route")),
               "direction": "response", "fields": sorted(set(fields))}
        if spec.get("direction", "response") != "response":
            raise PolicyError("only response masking is supported")
    return out


def canonical(spec: dict) -> str:
    return json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sign(key: str, tenant_id: str, agent_id: str, policy_id: str, version: int, kind: str, mode: str, spec_json: str,
         not_before: str, expires_at: str) -> str:
    msg = "\x1f".join([tenant_id, agent_id, policy_id, str(version), kind, mode, spec_json, not_before, expires_at])
    return hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()


def _row_out(r: dict) -> dict:
    return {"policy_id": r["policy_id"], "version": r["version"], "kind": r["kind"], "mode": r["mode"], "spec": jloads(r["spec"], {}),
            "targets": jloads(r["targets"], ["*"]), "status": r["status"], "reason": r["reason"], "created_by": r["created_by"],
            "created_at": iso(r["created_at"]), "published_at": iso(r["published_at"]), "expires_at": iso(r["expires_at"]),
            "revoked_at": iso(r["revoked_at"]), "origin_incident": r["origin_incident"]}


def _latest(tenant_id: str, policy_id: str) -> dict | None:
    with db.get_engine().connect() as c:
        r = c.execute(select(models.policies).where(models.policies.c.tenant_id == tenant_id, models.policies.c.policy_id == policy_id)
                      .order_by(models.policies.c.version.desc()).limit(1)).first()
    return dict(r._mapping) if r else None


def _insert(tenant_id: str, policy_id: str, version: int, kind: str, mode: str, spec: dict, targets: list[str],
            ttl: timedelta, actor: str, reason: str, origin: int | None = None) -> dict:
    if mode not in MODES:
        raise PolicyError("mode must be monitor or enforce")
    if ttl <= timedelta(0) or ttl > MAX_TTL:
        raise PolicyError("ttl must be between 1 second and 30 days")
    if not targets or len(targets) > 100 or not all(isinstance(t, str) for t in targets):
        raise PolicyError("targets must be ['*'] or a list of agent ids")
    ts = utcnow()
    row = {"tenant_id": tenant_id, "policy_id": policy_id, "version": version, "kind": kind, "mode": mode,
           "spec": canonical(validate_spec(kind, spec)), "targets": json.dumps(sorted(set(targets))), "status": "draft",
           "created_by": actor, "created_at": ts, "published_at": None, "not_before": None, "expires_at": ts + ttl,
           "revoked_at": None, "reason": reason[:500], "origin_incident": origin}
    # expires_at is re-based on publication (see publish), so a draft does not burn its lifetime
    with db.get_engine().begin() as c:
        c.execute(models.policies.insert().values(**row))
    audit(tenant_id, actor, "policy.create", f"{policy_id}@{version}", {"kind": kind, "mode": mode, "ttl_s": int(ttl.total_seconds())})
    return _row_out(row)


def create(tenant_id: str, actor: str, kind: str, mode: str, spec: dict, targets: list[str] | None = None,
           ttl_hours: float = 24, reason: str = "", origin_incident: int | None = None) -> dict:
    return _insert(tenant_id, str(uuid.uuid4()), 1, kind, mode, spec, targets or ["*"], timedelta(hours=ttl_hours), actor, reason, origin_incident)


def new_version(tenant_id: str, actor: str, policy_id: str, spec: dict | None = None, mode: str | None = None,
                ttl_hours: float | None = None, reason: str = "") -> dict:
    cur = _latest(tenant_id, policy_id)
    if not cur:
        raise LookupError("policy not found")
    ttl = timedelta(hours=ttl_hours) if ttl_hours else DEFAULT_TTL
    return _insert(tenant_id, policy_id, cur["version"] + 1, cur["kind"], mode or cur["mode"], spec if spec is not None else jloads(cur["spec"], {}),
                   jloads(cur["targets"], ["*"]), ttl, actor, reason or f"new version of v{cur['version']}", cur["origin_incident"])


def publish(tenant_id: str, actor: str, policy_id: str, version: int | None = None) -> dict:
    with db.get_engine().begin() as c:
        q = select(models.policies).where(models.policies.c.tenant_id == tenant_id, models.policies.c.policy_id == policy_id)
        q = q.where(models.policies.c.version == version) if version else q.order_by(models.policies.c.version.desc()).limit(1)
        r = c.execute(q).first()
        if not r:
            raise LookupError("policy not found")
        if r.status != "draft":
            raise PolicyError(f"only drafts can be published (this one is {r.status})")
        ts = utcnow()
        ttl = as_utc(r.expires_at) - as_utc(r.created_at)
        c.execute(update(models.policies).where(models.policies.c.tenant_id == tenant_id, models.policies.c.policy_id == policy_id,
                                                models.policies.c.version == r.version)
                  .values(status="published", published_at=ts, not_before=ts, expires_at=ts + ttl))
        # a newer published version supersedes older ones: keep a single live version per policy
        c.execute(update(models.policies).where(models.policies.c.tenant_id == tenant_id, models.policies.c.policy_id == policy_id,
                                                models.policies.c.version < r.version, models.policies.c.status == "published")
                  .values(status="revoked", revoked_at=ts, reason="superseded"))
    audit(tenant_id, actor, "policy.publish", f"{policy_id}@{r.version}", {"kind": r.kind, "mode": r.mode})
    return _row_out(_latest(tenant_id, policy_id) or {})


def revoke(tenant_id: str, actor: str, policy_id: str, reason: str = "") -> int:
    ts = utcnow()
    with db.get_engine().begin() as c:
        n = c.execute(update(models.policies).where(models.policies.c.tenant_id == tenant_id, models.policies.c.policy_id == policy_id,
                                                    models.policies.c.status.in_(["published", "draft"]))
                      .values(status="revoked", revoked_at=ts, reason=(reason or "revoked")[:500])).rowcount
    if n:
        audit(tenant_id, actor, "policy.revoke", policy_id, {"reason": reason})
    return n


def rollback(tenant_id: str, actor: str, policy_id: str, to_version: int) -> dict:
    """Re-issue an older version's spec as a new, published version (versions only ever increase)."""
    with db.get_engine().connect() as c:
        old = c.execute(select(models.policies).where(models.policies.c.tenant_id == tenant_id, models.policies.c.policy_id == policy_id,
                                                      models.policies.c.version == to_version)).first()
    if not old:
        raise LookupError("version not found")
    draft = new_version(tenant_id, actor, policy_id, spec=jloads(old.spec, {}), mode=old.mode, reason=f"rollback to v{to_version}")
    audit(tenant_id, actor, "policy.rollback", f"{policy_id}", {"to_version": to_version, "new_version": draft["version"]})
    return publish(tenant_id, actor, policy_id, draft["version"])


def list_policies(tenant_id: str, status: str | None = None) -> list[dict]:
    q = select(models.policies).where(models.policies.c.tenant_id == tenant_id)
    if status:
        q = q.where(models.policies.c.status == status)
    with db.get_engine().connect() as c:
        rows = [dict(r._mapping) for r in c.execute(q.order_by(models.policies.c.created_at.desc()))]
        st = [dict(r._mapping) for r in c.execute(select(models.policy_status).where(models.policy_status.c.tenant_id == tenant_id))]
    out = []
    for r in rows:
        o = _row_out(r)
        o["agents"] = [{"agent_id": s["agent_id"], "state": s["state"], "enforced": bool(s["enforced"]), "detail": s["detail"],
                        "reported_at": iso(s["reported_at"])} for s in st if s["policy_id"] == r["policy_id"] and s["version"] == r["version"]]
        o["effective_state"] = effective_state(o)
        out.append(o)
    return out


def effective_state(p: dict) -> str:
    """What is honestly true about a policy: never 'blocking' unless an agent reported enforced=true."""
    if p["status"] == "revoked":
        return "revoked"
    if p["status"] == "draft":
        return "proposed"
    if p["expires_at"] and as_utc(datetime.fromisoformat(p["expires_at"].replace("Z", "+00:00"))) < utcnow():
        return "expired"
    agents = p.get("agents", [])
    if any(a["state"] == "applied" and a["enforced"] for a in agents):
        return "enforced"
    if any(a["state"] == "applied" for a in agents):
        return "monitoring_only"
    if agents and all(a["state"] in ("unsupported", "rejected") for a in agents):
        return "not_enforceable"
    return "published" if not agents else "acknowledged"


def envelope_for_agent(tenant_id: str, agent_id: str, key_epoch: int) -> dict:
    key = security.policy_key(tenant_id, agent_id, key_epoch)
    now = utcnow()
    with db.get_engine().connect() as c:
        rows = [dict(r._mapping) for r in c.execute(select(models.policies).where(
            models.policies.c.tenant_id == tenant_id, models.policies.c.status.in_(["published", "revoked"]))
            .order_by(models.policies.c.policy_id, models.policies.c.version))]
    live: dict[str, dict] = {}
    revoked: dict[str, int] = {}
    for r in rows:
        targets = jloads(r["targets"], ["*"])
        if "*" not in targets and agent_id not in targets:
            continue
        if r["status"] == "revoked":
            if r["revoked_at"] and as_utc(r["revoked_at"]) > now - timedelta(days=31):
                revoked[r["policy_id"]] = max(revoked.get(r["policy_id"], 0), r["version"])
            continue
        if as_utc(r["expires_at"]) <= now or (r["not_before"] and as_utc(r["not_before"]) > now):
            continue
        live[r["policy_id"]] = r
    pols = []
    for pid, r in sorted(live.items()):
        nb, ex = iso(r["not_before"]) or "", iso(r["expires_at"]) or ""
        pols.append({"policy_id": pid, "version": r["version"], "kind": r["kind"], "mode": r["mode"], "spec": r["spec"],
                     "not_before": nb, "expires_at": ex,
                     "signature": sign(key, tenant_id, agent_id, pid, r["version"], r["kind"], r["mode"], r["spec"], nb, ex)})
    rev = [{"policy_id": pid, "version": v} for pid, v in sorted(revoked.items()) if pid not in live]
    revision = hashlib.sha256(json.dumps([[p["policy_id"], p["version"]] for p in pols] + [[r["policy_id"], r["version"]] for r in rev]).encode()).hexdigest()[:16]
    return {"tenant_id": tenant_id, "agent_id": agent_id, "generated_at": iso(now), "revision": revision, "policies": pols, "revoked": rev}


def record_ack(tenant_id: str, agent_id: str, policy_id: str, version: int, state: str, enforced: bool, detail: str) -> None:
    if state not in ("received", "applied", "rejected", "unsupported"):
        raise PolicyError("invalid state")
    with db.get_engine().begin() as c:
        exists = c.execute(select(models.policies.c.policy_id).where(
            models.policies.c.tenant_id == tenant_id, models.policies.c.policy_id == policy_id, models.policies.c.version == version)).first()
        if not exists:
            raise LookupError("unknown policy")
        upsert_replace(c, models.policy_status, [{"tenant_id": tenant_id, "agent_id": agent_id, "policy_id": policy_id, "version": version,
                                                  "state": state, "enforced": bool(enforced and state == "applied"),
                                                  "detail": detail[:300], "reported_at": utcnow()}],
                       ["tenant_id", "agent_id", "policy_id", "version"])
    audit(tenant_id, f"agent:{agent_id}", "policy.ack", f"{policy_id}@{version}", {"state": state, "enforced": enforced})


def mitigate_incident(tenant_id: str, actor: str, incident: dict, kind: str = "rate_limit", mode: str = "monitor",
                      limit_per_minute: int = 10, ttl_hours: float = 24) -> dict:
    """Virtual patch proposal for a BOLA incident. Always created as a draft: a human publishes it."""
    if kind == "block_principal":
        spec = {"principal_ref": incident["principal_ref"], "route": incident["route"]}
    elif kind == "rate_limit":
        spec = {"method": "*", "route": incident["route"], "limit_per_minute": limit_per_minute, "principal_ref": incident["principal_ref"]}
    elif kind == "block_route":
        spec = {"method": "*", "route": incident["route"]}
    else:
        raise PolicyError("incident mitigation supports rate_limit, block_principal and block_route")
    p = create(tenant_id, actor, kind, mode, spec, ttl_hours=ttl_hours, reason=f"BOLA incident #{incident['id']}", origin_incident=incident["id"])
    with db.get_engine().begin() as c:
        c.execute(update(models.incidents).where(models.incidents.c.tenant_id == tenant_id, models.incidents.c.id == incident["id"])
                  .values(mitigation_policy_id=p["policy_id"]))
    return p

