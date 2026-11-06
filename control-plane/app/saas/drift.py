"""Phase 6: contract registry and Specification Drift.

A CI/CD pipeline publishes an OpenAPI contract per service (`register_contract`). The engine then
compares what production really does (inventory, query parameters, inferred request/response
schemas) with what the contract declares and records one finding per difference:

  new_endpoint            observed route absent from the contract
  undeclared_method       route declared, but not with this HTTP method
  new_parameter           query parameter never declared
  undeclared_status       2xx status never declared
  extra_response_field    field in responses that the contract does not declare
  unexpected_sensitive_data   ... and it looks like sensitive data (critical/high)
  new_request_field       field clients send that the contract does not declare
  missing_field           declared *required* response field that real responses lack (breaking)
  type_change             observed type incompatible with the declared type (breaking)
  required_change         declared required, but optional in practice (breaking)
  format_change           observed format differs from the declared format

Findings are de-duplicated per (contract, kind, method, route, field) and carry `breaking` and
`sensitive` flags. Evidence needs MIN_SAMPLES observed bodies before absence-based findings
(missing_field / required_change) are raised.
"""
import hashlib
import json
import uuid
from typing import Any

import yaml
from sqlalchemy import select, update
from sqlalchemy.engine import Connection

from .. import db
from ..paths import matches, normalize_catalog_path
from ..schema import flatten
from . import classify, models
from .store import iso, jloads, utcnow

MIN_SAMPLES = 5
MAX_SPEC_BYTES = 4 * 1024 * 1024
MAX_YAML_DEPTH = 64          # nesting of the document itself
MAX_EXPANDED_NODES = 300_000  # nodes produced while inlining $refs (bounds fan-out bombs)
HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
WRITE = {"POST", "PUT", "PATCH", "DELETE"}
NOT_AN_ENDPOINT = {404, 405, 501}
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
BREAKING_KINDS = {"missing_field", "type_change", "required_change"}


class ContractError(ValueError):
    pass


# ---- contract parsing ------------------------------------------------------------------------------------------------

def reduce_schema(s: Any, depth: int = 0) -> dict:
    """OpenAPI schema -> the comparable subset: type(s), format, required, properties, items."""
    if not isinstance(s, dict) or depth > 8:
        return {}
    out: dict = {}
    t = s.get("type")
    types = [t] if isinstance(t, str) else [x for x in t if isinstance(x, str)] if isinstance(t, list) else []
    if s.get("nullable") is True and types:
        types.append("null")
    if types:
        out["type"] = sorted(set(types))
    if isinstance(s.get("format"), str):
        out["format"] = s["format"]
    props: dict[str, dict] = {}
    required: set[str] = set(r for r in s.get("required", []) if isinstance(r, str)) if isinstance(s.get("required"), list) else set()
    for sub in s.get("allOf", []) or []:
        r = reduce_schema(sub, depth + 1)
        props.update(r.get("properties", {}))
        required |= set(r.get("required", []))
        out.setdefault("type", r.get("type", []) or None)
    alts = [reduce_schema(x, depth + 1) for key in ("oneOf", "anyOf") for x in (s.get(key) or [])]
    for r in alts:       # alternatives: any of their fields may appear, none is guaranteed
        for k, v in r.get("properties", {}).items():
            props.setdefault(k, v)
    if isinstance(s.get("properties"), dict):
        for k, v in s["properties"].items():
            props[k] = reduce_schema(v, depth + 1)
    if props:
        out["properties"] = props
        out["required"] = sorted(required & set(props))
        out.setdefault("type", ["object"])
    if isinstance(s.get("items"), dict):
        out["items"] = reduce_schema(s["items"], depth + 1)
        out.setdefault("type", ["array"])
    return {k: v for k, v in out.items() if v not in (None, [])} if out else {}


class _Budget:
    """Counts the nodes created while inlining $refs: a tiny document can otherwise expand exponentially."""

    def __init__(self, left: int = MAX_EXPANDED_NODES):
        self.left = left


def _resolve(node: Any, root: dict, budget: _Budget, depth: int = 0) -> Any:
    """Inline local $refs (bounded depth AND bounded total size)."""
    budget.left -= 1
    if budget.left < 0:
        raise ContractError("the contract expands to too many nodes ($ref fan-out is limited)")
    if depth > 10:
        return {}
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/"):
            target: Any = root
            for part in ref[2:].split("/"):
                target = target.get(part, {}) if isinstance(target, dict) else {}
            return _resolve(target, root, budget, depth + 1)
        return {k: _resolve(v, root, budget, depth + 1) for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve(v, root, budget, depth + 1) for v in node]
    return node


def _load_document(raw: bytes | str) -> Any:
    """Parse JSON/YAML safely: no aliases (they allow exponential expansion), bounded nesting, no uncaught recursion."""
    try:
        depth = 0
        for ev in yaml.parse(raw):
            if isinstance(ev, yaml.AliasEvent):
                raise ContractError("YAML anchors and aliases are not accepted in contracts")
            if isinstance(ev, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                depth += 1
                if depth > MAX_YAML_DEPTH:
                    raise ContractError("document is nested too deeply")
            elif isinstance(ev, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                depth -= 1
        return yaml.safe_load(raw)
    except yaml.YAMLError as e:
        raise ContractError(f"invalid document: {e}") from e
    except RecursionError as e:
        raise ContractError("document is nested too deeply") from e


def _json_schema(content: Any, doc: dict, budget: _Budget) -> dict | None:
    for ctype, body in (content or {}).items():
        if "json" in str(ctype) and isinstance(body, dict) and "schema" in body:
            red = reduce_schema(_resolve(body["schema"], doc, budget))
            return red or None
    return None


def parse_contract(raw: bytes | str) -> list[dict]:
    """Return one dict per operation: method, route (normalised), raw_path, req, resp, query_params, statuses."""
    if len(raw) > MAX_SPEC_BYTES:
        raise ContractError("contract too large")
    doc = _load_document(raw)
    budget = _Budget()
    if not isinstance(doc, dict) or not str(doc.get("openapi", "")).startswith("3"):
        raise ContractError("not an OpenAPI 3.x document")
    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise ContractError("document has no paths")
    ops = []
    for p, item in paths.items():
        if not isinstance(item, dict) or not isinstance(p, str):
            continue
        common = [_resolve(x, doc, budget) for x in item.get("parameters", []) if isinstance(x, dict)]
        for m, op in item.items():
            if m.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            params = common + [_resolve(x, doc, budget) for x in op.get("parameters", []) if isinstance(x, dict)]
            query = sorted({x["name"] for x in params if x.get("in") == "query" and isinstance(x.get("name"), str)})
            resp, statuses = None, []
            for code, r in (op.get("responses") or {}).items():
                statuses.append(str(code))
                if str(code).startswith("2") and isinstance(r, dict) and resp is None:
                    resp = _json_schema(_resolve(r, doc, budget).get("content"), doc, budget)
            ops.append({"method": m.upper(), "route": normalize_catalog_path(p), "raw_path": p,
                        "req": _json_schema((_resolve(op.get("requestBody") or {}, doc, budget)).get("content"), doc, budget),
                        "resp": resp, "query_params": query, "statuses": sorted(statuses)})
    if not ops:
        raise ContractError("document has no operations")
    return ops


def register_contract(tenant_id: str, service: str, version: str, source_ref: str, raw: bytes, actor: str) -> dict:
    ops = parse_contract(raw)
    sha = hashlib.sha256(raw if isinstance(raw, bytes) else raw.encode()).hexdigest()
    cid = _new_id()
    with db.get_engine().begin() as c:
        dup = c.execute(select(models.contracts.c.contract_id).where(
            models.contracts.c.tenant_id == tenant_id, models.contracts.c.service == service,
            models.contracts.c.sha256 == sha, models.contracts.c.active.is_(True))).first()
        if dup:
            return {"contract_id": dup.contract_id, "service": service, "duplicate": True, "operations": len(ops)}
        previous = [r.contract_id for r in c.execute(select(models.contracts.c.contract_id).where(
            models.contracts.c.tenant_id == tenant_id, models.contracts.c.service == service, models.contracts.c.active.is_(True)))]
        c.execute(update(models.contracts).where(models.contracts.c.tenant_id == tenant_id, models.contracts.c.service == service)
                  .values(active=False))
        if previous:     # a new version supersedes the old one: its open findings no longer describe the current contract
            c.execute(update(models.drift_findings).where(models.drift_findings.c.tenant_id == tenant_id,
                                                          models.drift_findings.c.contract_id.in_(previous),
                                                          models.drift_findings.c.status == "open").values(status="resolved"))
        c.execute(models.contracts.insert().values(
            tenant_id=tenant_id, contract_id=cid, service=service, version=version, source_ref=source_ref[:256], sha256=sha,
            created_at=utcnow(), created_by=actor[:128], spec=raw.decode() if isinstance(raw, bytes) else raw, active=True))
        c.execute(models.contract_ops.insert(), [
            {"tenant_id": tenant_id, "contract_id": cid, "method": o["method"], "route": o["route"], "raw_path": o["raw_path"],
             "req_schema": json.dumps(o["req"]) if o["req"] else None, "resp_schema": json.dumps(o["resp"]) if o["resp"] else None,
             "query_params": json.dumps(o["query_params"]), "statuses": json.dumps(o["statuses"])} for o in _dedupe_ops(ops)])
        created = evaluate(c, tenant_id, service=service, full=True)
    return {"contract_id": cid, "service": service, "version": version, "duplicate": False, "operations": len(ops),
            "findings": {"new": len(created), "breaking": sum(1 for f in created if f["breaking"]),
                         "critical": sum(1 for f in created if f["severity"] == "critical")}}


def _dedupe_ops(ops: list[dict]) -> list[dict]:
    seen, out = set(), []
    for o in ops:       # /users/{a} and /users/{b} normalise to the same route: keep the first
        k = (o["method"], o["route"])
        if k not in seen:
            seen.add(k)
            out.append(o)
    return out


def _new_id() -> str:
    return str(uuid.uuid4())


# ---- evaluation ------------------------------------------------------------------------------------------------------

def _compatible(observed: list[str], declared: list[str]) -> bool:
    if not declared or not observed:
        return True
    allowed = set(declared)
    if "number" in allowed:
        allowed.add("integer")
    if "null" in observed and "null" not in allowed:
        observed = [t for t in observed if t != "null"]     # a null in traffic is a value, not a type change
    return all(t in allowed for t in observed)


def _compare(direction: str, declared: dict, observed: dict, samples: int) -> list[dict]:
    """Field-level differences between a declared and an observed schema."""
    out: list[dict] = []
    dflat, oflat = flatten(declared), flatten(observed)
    for path, leaf in oflat.items():
        if path not in dflat:
            cat = classify.sensitive_category(leaf, path)
            out.append({"kind": ("unexpected_sensitive_data" if direction == "response" and cat else
                                 "extra_response_field" if direction == "response" else "new_request_field"),
                        "field": path, "detail": {"observed_type": leaf.get("type", []), "pii": leaf.get("x-pii", []), "category": cat},
                        "sensitive": bool(cat or leaf.get("x-pii"))})
            continue
        d = dflat[path]
        if not _compatible(leaf.get("type", []), d.get("type", [])):
            out.append({"kind": "type_change", "field": path, "sensitive": False,
                        "detail": {"declared_type": d.get("type", []), "observed_type": leaf.get("type", [])}})
        elif d.get("format") and leaf.get("format") and d["format"] != leaf["format"]:
            out.append({"kind": "format_change", "field": path, "sensitive": False,
                        "detail": {"declared_format": d["format"], "observed_format": leaf["format"]}})
    if direction == "response" and samples >= MIN_SAMPLES:
        d_required = _required_paths(declared)
        o_required = _required_paths(observed)
        for path in sorted(d_required):
            if path not in oflat:
                out.append({"kind": "missing_field", "field": path, "sensitive": False,
                            "detail": {"declared_required": True, "samples": samples}})
            elif path not in o_required:
                out.append({"kind": "required_change", "field": path, "sensitive": False,
                            "detail": {"declared_required": True, "observed": "sometimes absent", "samples": samples}})
    return out


def _required_paths(schema: dict, prefix: str = "") -> set[str]:
    out: set[str] = set()
    for name in schema.get("required", []):
        out.add(f"{prefix}.{name}" if prefix else name)
    for k, v in schema.get("properties", {}).items():
        p = f"{prefix}.{k}" if prefix else k
        if k in schema.get("required", []):
            out |= _required_paths(v, p)
    return out


def _severity(kind: str, f: dict, method: str, has_2xx: bool, category: str | None) -> str:
    if kind == "unexpected_sensitive_data":
        return "critical" if category in ("credential", "financial", "national_id", "payment_card", "health") else "high"
    return {"new_endpoint": "high" if has_2xx else "medium",
            "undeclared_method": "high" if method in WRITE else "medium",
            "new_parameter": "medium" if classify.NAME_RULES[0][1].search(f.get("field", "")) else "low",
            "undeclared_status": "low", "extra_response_field": "medium", "new_request_field": "low",
            "missing_field": "high", "type_change": "high", "required_change": "medium", "format_change": "medium"}[kind]


def evaluate(conn: Connection, tenant_id: str, service: str | None = None, touched: set[tuple[str, str]] | None = None,
             full: bool = False) -> list[dict]:
    """Compute findings for the active contract(s). `touched` limits work to operations seen in a batch.
    Returns the findings created for the first time."""
    cq = select(models.contracts).where(models.contracts.c.tenant_id == tenant_id, models.contracts.c.active.is_(True))
    if service:
        cq = cq.where(models.contracts.c.service.in_([service, "*"]))
    created: list[dict] = []
    for contract in [dict(r._mapping) for r in conn.execute(cq)]:
        created += _evaluate_contract(conn, tenant_id, contract, touched, full)
    return created


def _evaluate_contract(conn: Connection, tenant_id: str, contract: dict, touched: set[tuple[str, str]] | None, full: bool) -> list[dict]:
    cid, svc = contract["contract_id"], contract["service"]
    ops = [dict(r._mapping) for r in conn.execute(select(models.contract_ops).where(
        models.contract_ops.c.tenant_id == tenant_id, models.contract_ops.c.contract_id == cid))]
    iq = select(models.inventory).where(models.inventory.c.tenant_id == tenant_id)
    sq = select(models.inferred).where(models.inferred.c.tenant_id == tenant_id)
    if svc != "*":
        iq = iq.where(models.inventory.c.service == svc)
    if touched is not None and not full:      # incremental evaluation only loads what the batch touched
        routes = {r for _, r in touched}
        iq = iq.where(models.inventory.c.route.in_(routes))
        sq = sq.where(models.inferred.c.route.in_(routes))
    inv = [dict(r._mapping) for r in conn.execute(iq)]
    if touched is not None and not full:
        inv = [i for i in inv if (i["method"], i["route"]) in touched]
    schemas = {(r.service, r.method, r.route, r.direction): (jloads(r.schema, {}), r.samples) for r in conn.execute(sq)}
    accepted = [dict(r._mapping) for r in conn.execute(select(models.accepted).where(models.accepted.c.tenant_id == tenant_id))]
    found: dict[tuple, dict] = {}
    has_2xx = False

    def add(kind: str, i: dict, field: str, detail: dict, sensitive: bool = False, category: str | None = None):
        sev = _severity(kind, {"field": field}, i["method"], has_2xx, category)
        found[(kind, i["method"], i["route"], field)] = {
            "kind": kind, "severity": sev, "method": i["method"], "route": i["route"], "field": field, "detail": detail,
            "breaking": kind in BREAKING_KINDS, "sensitive": sensitive, "occurrences": i["hits"]}

    for i in inv:
        statuses = {int(k) for k in jloads(i["statuses"], {})}
        if statuses and statuses <= NOT_AN_ENDPOINT:
            continue
        has_2xx = any(200 <= s < 300 for s in statuses)
        same_route = [o for o in ops if matches(o["route"], i["route"])]
        op = next((o for o in same_route if o["method"] == i["method"]), None)
        if not same_route:
            if not any(a["method"] in ("*", i["method"]) and matches(a["route"], i["route"]) for a in accepted):
                add("new_endpoint", i, "", {"statuses": sorted(statuses)})
            continue
        if op is None:
            add("undeclared_method", i, "", {"declared_methods": sorted(o["method"] for o in same_route)})
            continue
        declared_q = set(jloads(op["query_params"], []))
        for q in jloads(i["query_keys"], []):
            if q not in declared_q:
                add("new_parameter", i, q, {"in": "query"})
        declared_codes = set(jloads(op["statuses"], []))
        if declared_codes and "default" not in declared_codes:
            for s in sorted(x for x in statuses if 200 <= x < 300):
                if str(s) not in declared_codes and not any(c.endswith("XX") and c[0] == str(s)[0] for c in declared_codes):
                    add("undeclared_status", i, str(s), {"declared": sorted(declared_codes)})
        for direction, key in (("response", "resp_schema"), ("request", "req_schema")):
            declared = jloads(op[key], {})
            obs, n = schemas.get((i["service"], i["method"], i["route"], direction), ({}, 0))
            if not declared or not obs:
                continue       # nothing to compare (no body captured, or the contract declares no JSON body)
            for f in _compare(direction, declared, obs, n):
                cat = f["detail"].get("category") if isinstance(f["detail"], dict) else None
                add(f["kind"], i, f["field"], f["detail"], f["sensitive"], cat)

    ts, created = utcnow(), []
    existing = {(r.kind, r.method, r.route, r.field): r for r in conn.execute(select(models.drift_findings).where(
        models.drift_findings.c.tenant_id == tenant_id, models.drift_findings.c.contract_id == cid))}
    rows = []
    for k, f in found.items():
        old = existing.get(k)
        if old and old.status == "accepted":
            continue
        rows.append({"tenant_id": tenant_id, "contract_id": cid, "service": svc, "kind": f["kind"], "severity": f["severity"],
                     "method": f["method"], "route": f["route"], "field": f["field"], "detail": json.dumps(f["detail"], sort_keys=True),
                     "breaking": f["breaking"], "sensitive": f["sensitive"],
                     "first_seen": old.first_seen if old else ts, "last_seen": ts,
                     "occurrences": max(f["occurrences"], 1), "status": "open"})
        if old is None or old.status == "resolved":
            created.append({**f, "service": svc})
    for r in rows:
        conn.execute(db._insert(models.drift_findings).values(**r).on_conflict_do_update(
            index_elements=["tenant_id", "contract_id", "kind", "method", "route", "field"],
            set_={"severity": r["severity"], "detail": r["detail"], "last_seen": r["last_seen"], "occurrences": r["occurrences"],
                  "status": "open", "breaking": r["breaking"], "sensitive": r["sensitive"]}))
    if full:        # a complete evaluation also closes findings that stopped reproducing
        gone = [v.id for k, v in existing.items() if k not in found and v.status == "open"]
        if gone:
            conn.execute(update(models.drift_findings).where(models.drift_findings.c.id.in_(gone)).values(status="resolved"))
    return created


# ---- reads -----------------------------------------------------------------------------------------------------------

def list_findings(tenant_id: str, status: str | None = "open", severity: str | None = None, kind: str | None = None,
                  limit: int = 200, offset: int = 0) -> dict:
    q = select(models.drift_findings).where(models.drift_findings.c.tenant_id == tenant_id)
    if status:
        q = q.where(models.drift_findings.c.status == status)
    if severity:
        q = q.where(models.drift_findings.c.severity == severity)
    if kind:
        q = q.where(models.drift_findings.c.kind == kind)
    with db.get_engine().connect() as c:
        rows = [dict(r._mapping) for r in c.execute(q.order_by(models.drift_findings.c.id.desc()).limit(limit).offset(offset))]
    items = [_finding_out(r) for r in rows]
    items.sort(key=lambda f: (-SEV_RANK[f["severity"]], f["route"]))
    summary: dict[str, int] = {}
    for f in items:
        summary[f["severity"]] = summary.get(f["severity"], 0) + 1
    return {"summary": {"total": len(items), "by_severity": summary, "breaking": sum(1 for f in items if f["breaking"]),
                        "sensitive": sum(1 for f in items if f["sensitive"])}, "items": items}


def _finding_out(r: dict) -> dict:
    return {"id": r["id"], "contract_id": r["contract_id"], "service": r["service"], "kind": r["kind"], "severity": r["severity"],
            "method": r["method"], "route": r["route"], "field": r["field"], "detail": jloads(r["detail"], {}),
            "breaking": bool(r["breaking"]), "sensitive": bool(r["sensitive"]), "status": r["status"],
            "first_seen": iso(r["first_seen"]), "last_seen": iso(r["last_seen"]), "occurrences": r["occurrences"],
            "ui": {"tone": "red" if r["sensitive"] or r["severity"] in ("critical", "high") else "amber"}}


def diff_view(tenant_id: str, finding_id: int) -> dict | None:
    """Structure for an interactive side-by-side viewer: expected contract schema vs observed production schema,
    flattened into rows with a status the UI maps to colours (sensitive/extra => red)."""
    with db.get_engine().connect() as c:
        f = c.execute(select(models.drift_findings).where(models.drift_findings.c.tenant_id == tenant_id,
                                                          models.drift_findings.c.id == finding_id)).first()
        if not f:
            return None
        op = c.execute(select(models.contract_ops).where(models.contract_ops.c.tenant_id == tenant_id,
                                                         models.contract_ops.c.contract_id == f.contract_id,
                                                         models.contract_ops.c.method == f.method,
                                                         models.contract_ops.c.route == f.route)).first()
        direction = "request" if f.kind == "new_request_field" else "response"
        inf = c.execute(select(models.inferred).where(models.inferred.c.tenant_id == tenant_id, models.inferred.c.method == f.method,
                                                      models.inferred.c.route == f.route,
                                                      models.inferred.c.direction == direction)).first()
    expected = jloads(op.resp_schema if direction == "response" else op.req_schema, {}) if op else {}
    observed = jloads(inf.schema, {}) if inf else {}
    dflat, oflat = flatten(expected), flatten(observed)
    rows = []
    for path in sorted(set(dflat) | set(oflat)):
        d, o = dflat.get(path), oflat.get(path)
        if d is not None and o is not None and not _compatible(o.get("type", []), d.get("type", [])):
            status = "type_changed"
        elif d and not o:
            status = "missing"
        elif o and not d:
            status = "extra"
        else:
            status = "same"
        pii = (o or {}).get("x-pii", [])
        rows.append({"path": path, "expected_type": (d or {}).get("type"), "observed_type": (o or {}).get("type"),
                     "status": status, "pii": pii, "sensitive": bool(pii) or (status == "extra" and bool(classify.sensitive_category(o or {}, path))),
                     "highlight": path == f.field})
    return {"finding": _finding_out(dict(f._mapping)), "direction": direction, "expected": expected, "observed": observed, "rows": rows}


def resolve_finding(tenant_id: str, finding_id: int, status: str) -> bool:
    with db.get_engine().begin() as c:
        return c.execute(update(models.drift_findings).where(models.drift_findings.c.tenant_id == tenant_id,
                                                             models.drift_findings.c.id == finding_id).values(status=status)).rowcount > 0


def list_contracts(tenant_id: str) -> list[dict]:
    with db.get_engine().connect() as c:
        rows = c.execute(select(models.contracts.c.contract_id, models.contracts.c.service, models.contracts.c.version,
                                models.contracts.c.source_ref, models.contracts.c.sha256, models.contracts.c.created_at,
                                models.contracts.c.created_by, models.contracts.c.active)
                         .where(models.contracts.c.tenant_id == tenant_id).order_by(models.contracts.c.created_at.desc())).fetchall()
    return [{"contract_id": r.contract_id, "service": r.service, "version": r.version, "source_ref": r.source_ref,
             "sha256": r.sha256, "created_at": iso(r.created_at), "created_by": r.created_by, "active": bool(r.active)} for r in rows]

