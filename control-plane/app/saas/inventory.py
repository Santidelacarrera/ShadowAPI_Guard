"""Phase 3 + 4: API discovery (inventory with Shadow API classification) and OpenAPI reconstruction,
both per tenant. Built from validated v1 events; no raw values are ever stored, only counters,
parameter names and inferred schema shapes."""
import json
from dataclasses import dataclass, field
from datetime import datetime
from datetime import date as _date
from typing import Any

from sqlalchemy import select
from sqlalchemy.engine import Connection

from .. import db
from ..openapi_export import _params
from ..paths import matches
from ..schema import infer, merge, parse_body, to_openapi_schema
from . import models
from .store import as_utc, iso, jloads, load_for_update, upsert_replace

NOT_AN_ENDPOINT = {404, 405, 501}     # the server says this route does not exist
METHOD_BADGE = {"GET": "emerald", "POST": "blue", "PUT": "amber", "PATCH": "violet", "DELETE": "red"}
AUDIT_TAG = {"shadow": "Shadow API", "documented": "Contrato Oficial", "accepted": "Aceptado",
             "undocumented": "Sin contrato", "not_an_endpoint": "No es un endpoint"}
MAX_LIST = 64


@dataclass
class Obs:
    """One accepted event, reduced to what the analysis engines need."""
    event_id: str
    agent_id: str
    observed_at: datetime
    service: str
    method: str
    route: str
    host: str | None
    status: int | None
    query_keys: list[str]
    principal_ref: str | None
    object_refs: list[str]
    local_bola: dict | None
    source: str | None
    req_body: str | None = None
    resp_body: str | None = None
    extra: dict = field(default_factory=dict)


def _merge_list(old: list, new: list, limit: int = MAX_LIST) -> list:
    out = list(old)
    for v in new:
        if v and v not in out and len(out) < limit:
            out.append(v)
    return sorted(out)


def update(conn: Connection, tenant_id: str, obs: list[Obs]) -> list[tuple[str, str, str]]:
    """Upsert inventory rows and inferred schemas. Returns the (service, method, route) keys touched."""
    keys = ["service", "method", "route"]
    agg: dict[tuple, dict] = {}
    for o in obs:
        a = agg.setdefault((o.service, o.method, o.route), {"hits": 0, "first": o.observed_at, "last": o.observed_at,
                                                           "statuses": {}, "hosts": [], "qk": [], "src": []})
        a["hits"] += 1
        a["first"], a["last"] = min(a["first"], o.observed_at), max(a["last"], o.observed_at)
        if o.status is not None:
            a["statuses"][str(o.status)] = a["statuses"].get(str(o.status), 0) + 1
        a["hosts"] = _merge_list(a["hosts"], [o.host] if o.host else [])
        a["qk"] = _merge_list(a["qk"], o.query_keys)
        a["src"] = _merge_list(a["src"], [o.source] if o.source else [], 8)
    existing = load_for_update(conn, models.inventory, keys, list(agg), tenant_id)
    rows = []
    for k, a in agg.items():
        old = existing.get(k)
        statuses = jloads(old["statuses"], {}) if old else {}
        for code, n in a["statuses"].items():
            statuses[code] = statuses.get(code, 0) + n
        rows.append({
            "tenant_id": tenant_id, "service": k[0], "method": k[1], "route": k[2],
            "hits": (old["hits"] if old else 0) + a["hits"],
            "first_seen": min(as_utc(old["first_seen"]), a["first"]) if old else a["first"],
            "last_seen": max(as_utc(old["last_seen"]), a["last"]) if old else a["last"],
            "statuses": json.dumps(statuses, sort_keys=True),
            "hosts": json.dumps(_merge_list(jloads(old["hosts"], []) if old else [], a["hosts"])),
            "query_keys": json.dumps(_merge_list(jloads(old["query_keys"], []) if old else [], a["qk"])),
            "sources": json.dumps(_merge_list(jloads(old["sources"], []) if old else [], a["src"], 8)),
        })
    upsert_replace(conn, models.inventory, rows, ["tenant_id", *keys])
    return list(agg)


def update_schemas(conn: Connection, tenant_id: str, obs: list[Obs]) -> list[tuple[str, str, str, str, dict]]:
    """Infer schemas from (already redacted) JSON bodies. Returns (service, method, route, direction, merged_schema) changed."""
    keys = ["service", "method", "route", "direction"]
    acc: dict[tuple, tuple[dict, int]] = {}
    for o in obs:
        if o.status in NOT_AN_ENDPOINT:
            continue
        for direction, body, ok in (("request", o.req_body, True),
                                    ("response", o.resp_body, o.status is not None and 200 <= o.status < 300)):
            parsed = parse_body(body) if (body and ok) else None
            if parsed is None:
                continue
            k = (o.service, o.method, o.route, direction)
            sch, n = acc.get(k, ({}, 0))
            acc[k] = (merge(sch, infer(parsed)) if sch else infer(parsed), n + 1)
    if not acc:
        return []
    existing = load_for_update(conn, models.inferred, keys, list(acc), tenant_id)
    rows, changed = [], []
    now = as_utc(max(o.observed_at for o in obs))
    for k, (sch, n) in acc.items():
        old = existing.get(k)
        merged = merge(jloads(old["schema"], {}), sch) if old else sch
        rows.append({"tenant_id": tenant_id, "service": k[0], "method": k[1], "route": k[2], "direction": k[3],
                     "schema": json.dumps(merged, sort_keys=True), "samples": (old["samples"] if old else 0) + n, "updated_at": now})
        changed.append((*k, merged))
    upsert_replace(conn, models.inferred, rows, ["tenant_id", *keys])
    return changed


# ---- reads -----------------------------------------------------------------------------------------------------------

def _contract_ops(tenant_id: str) -> list[dict]:
    """Operations of the active contracts, with their service."""
    with db.get_engine().connect() as c:
        q = select(models.contract_ops.c.method, models.contract_ops.c.route, models.contracts.c.service) \
            .select_from(models.contract_ops.join(models.contracts, (models.contracts.c.tenant_id == models.contract_ops.c.tenant_id)
                                                  & (models.contracts.c.contract_id == models.contract_ops.c.contract_id))) \
            .where(models.contracts.c.tenant_id == tenant_id, models.contracts.c.active.is_(True))
        return [dict(r._mapping) for r in c.execute(q)]


def _accepted(tenant_id: str) -> list[dict]:
    with db.get_engine().connect() as c:
        return [dict(r._mapping) for r in c.execute(select(models.accepted).where(models.accepted.c.tenant_id == tenant_id))]


def classify_item(item: dict, ops: list[dict], accepted: list[dict]) -> str:
    statuses = {int(k) for k in item["statuses"]}
    if statuses and statuses <= NOT_AN_ENDPOINT:
        return "not_an_endpoint"
    applicable = [o for o in ops if o["service"] in (item["service"], "*")]
    if not applicable:
        return "undocumented"
    if any(o["method"] == item["method"] and matches(o["route"], item["route"]) for o in applicable):
        return "documented"
    if any(a["method"] in ("*", item["method"]) and matches(a["route"], item["route"]) for a in accepted):
        return "accepted"
    return "shadow"


def list_items(tenant_id: str, service: str | None = None, classification: str | None = None,
               include_noise: bool = False) -> dict[str, Any]:
    with db.get_engine().connect() as c:
        q = select(models.inventory).where(models.inventory.c.tenant_id == tenant_id)
        if service:
            q = q.where(models.inventory.c.service == service)
        rows = [dict(r._mapping) for r in c.execute(q.order_by(models.inventory.c.route, models.inventory.c.method))]
    ops, acc = _contract_ops(tenant_id), _accepted(tenant_id)
    items = []
    for r in rows:
        r["statuses"] = jloads(r["statuses"], {})
        cls = classify_item(r, ops, acc)
        if cls == "not_an_endpoint" and not include_noise:
            continue
        if classification and cls != classification:
            continue
        items.append({
            "service": r["service"], "method": r["method"], "route": r["route"], "hits": r["hits"],
            "first_seen": iso(r["first_seen"]), "last_seen": iso(r["last_seen"]), "statuses": r["statuses"],
            "hosts": jloads(r["hosts"], []), "query_keys": jloads(r["query_keys"], []), "sources": jloads(r["sources"], []),
            "classification": cls, "audit_tag": AUDIT_TAG[cls],
            "ui": {"method_badge": METHOD_BADGE.get(r["method"], "slate"), "tag_tone": "red" if cls == "shadow" else "emerald" if cls == "documented" else "slate"},
        })
    unused = [{"service": o["service"], "method": o["method"], "route": o["route"]} for o in ops
              if not service or o["service"] == service
              if not any(i["method"] == o["method"] and (o["service"] in (i["service"], "*")) and matches(o["route"], i["route"]) for i in items)]
    summary = {"total": len(items), "shadow": sum(1 for i in items if i["classification"] == "shadow"),
               "documented": sum(1 for i in items if i["classification"] == "documented"),
               "accepted": sum(1 for i in items if i["classification"] == "accepted"),
               "undocumented": sum(1 for i in items if i["classification"] == "undocumented"), "unused": len(unused)}
    return {"summary": summary, "items": items, "unused": unused}


# ---- OpenAPI reconstruction ----------------------------------------------------------------------------------------

def build_openapi(tenant_id: str, scope: str = "shadow", service: str | None = None) -> dict:
    """OpenAPI 3.1 draft reconstructed from the tenant's observed traffic."""
    inv = list_items(tenant_id, service)["items"]
    if scope == "shadow":
        inv = [i for i in inv if i["classification"] == "shadow"]
    with db.get_engine().connect() as c:
        rows = c.execute(select(models.inferred).where(models.inferred.c.tenant_id == tenant_id)).fetchall()
    schemas = {(r.service, r.method, r.route, r.direction): jloads(r.schema, {}) for r in rows}
    paths: dict = {}
    for i in inv:
        templ, names = _params(i["route"])
        ok_codes = sorted(c for c in i["statuses"] if c.startswith("2")) or ["200"]
        op: dict = {
            "summary": f"{i['method']} {i['route']} (reconstructed from traffic)",
            "x-shadowapi": {"service": i["service"], "hits": i["hits"], "first_seen": i["first_seen"], "last_seen": i["last_seen"],
                            "classification": i["classification"], "observed_statuses": i["statuses"]},
            "responses": {c: {"description": f"Observed status {c}"} for c in ok_codes},
        }
        params: list[dict] = [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}} for n in names]
        params += [{"name": q, "in": "query", "required": False, "schema": {"type": "string"}} for q in i["query_keys"]]
        if params:
            op["parameters"] = params
        req = schemas.get((i["service"], i["method"], i["route"], "request"))
        if req:
            op["requestBody"] = {"content": {"application/json": {"schema": to_openapi_schema(req)}}}
        resp = schemas.get((i["service"], i["method"], i["route"], "response"))
        if resp:
            op["responses"][ok_codes[0]]["content"] = {"application/json": {"schema": to_openapi_schema(resp)}}
        paths.setdefault(templ, {})[i["method"].lower()] = op
    return {"openapi": "3.1.0",
            "info": {"title": f"Reconstructed API ({tenant_id}{'/' + service if service else ''})", "version": _date.today().isoformat(),
                     "description": "Draft generated from observed traffic. Review before adopting."},
            "paths": paths}


def accept(tenant_id: str, method: str, route: str, reason: str) -> None:
    from .store import utcnow
    with db.get_engine().begin() as c:
        upsert_replace(c, models.accepted, [{"tenant_id": tenant_id, "method": method, "route": route, "reason": reason,
                                             "created_at": utcnow()}], ["tenant_id", "method", "route"])

