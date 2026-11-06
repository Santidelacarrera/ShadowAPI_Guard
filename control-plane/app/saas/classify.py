"""Phase 7: data classification of the fields an API actually returns/accepts.

Two evidence sources, kept apart in the result (`source`): redaction markers produced by the agent
or the redactor (`[REDACTED:EMAIL]` => the *value* was an e-mail, strong evidence) and field names
(`internal_salary` => likely financial, heuristic). Only field *paths and categories* are stored."""
import re

from sqlalchemy import select
from sqlalchemy.engine import Connection

from .. import db
from ..schema import flatten
from . import models
from .store import as_utc, iso, upsert_replace

# bandit B105 accepted: "credential" labels a data category, it is not a credential
MARKER_CATEGORY = {"EMAIL": "email", "CARD": "payment_card", "RUT": "national_id", "SECRET": "credential",  # nosec B105
                   "JWT": "credential", "BEARER": "credential", "TOKEN": "credential", "APIKEY": "credential",  # nosec B105
                   "PHONE": "phone", "IBAN": "financial"}
NAME_RULES: list[tuple[str, re.Pattern]] = [
    ("credential", re.compile(r"pass(word|wd)?$|secret|token|api_?key|authorization|private_?key", re.I)),
    ("national_id", re.compile(r"(^|_)(rut|dni|ssn|passport|pasaporte|curp|cpf|nif)($|_)", re.I)),
    ("email", re.compile(r"e-?mail", re.I)),
    ("phone", re.compile(r"phone|telefono|mobile|celular|(^|_)tel($|_)", re.I)),
    ("financial", re.compile(r"salary|sueldo|income|iban|account_?(number|no)|balance|card_?(number|no)|credit", re.I)),
    ("health", re.compile(r"diagnos|medical|patient|paciente|allerg|prescription", re.I)),
    ("address", re.compile(r"address|direccion|street|postal|zip_?code", re.I)),
    ("birth_date", re.compile(r"birth|dob|nacimiento", re.I)),
]
SEVERITY = {"credential": "critical", "national_id": "high", "payment_card": "critical", "financial": "high", "health": "high",
            "email": "medium", "phone": "medium", "address": "medium", "birth_date": "medium"}


def categorize(schema: dict) -> list[tuple[str, str, str]]:
    """(field_path, category, source) for every sensitive-looking field of an inferred schema."""
    out = []
    for path, leaf in flatten(schema).items():
        name = re.sub(r"\[\]$", "", path.rsplit(".", 1)[-1])
        marker_cats = {MARKER_CATEGORY[m] for m in leaf.get("x-pii", []) if m in MARKER_CATEGORY}
        for cat in sorted(marker_cats):
            out.append((path, cat, "marker"))
        if not marker_cats:
            for cat, rx in NAME_RULES:
                if rx.search(name):
                    out.append((path, cat, "name"))
                    break
    return out


def update(conn: Connection, tenant_id: str, changed: list[tuple[str, str, str, str, dict]]) -> list[dict]:
    """Persist classification for changed schemas; returns the rows (for drift/sensitivity checks)."""
    rows, ts = [], None
    for _service, method, route, direction, schema in changed:
        from .store import utcnow
        ts = ts or utcnow()
        for path, cat, source in categorize(schema):
            rows.append({"tenant_id": tenant_id, "method": method, "route": route, "direction": direction, "field": path,
                         "category": cat, "source": source, "first_seen": ts, "last_seen": ts})
    if rows:
        existing = {(r.method, r.route, r.direction, r.field, r.category): r.first_seen for r in conn.execute(
            select(models.classification).where(models.classification.c.tenant_id == tenant_id,
                                                models.classification.c.route.in_({r["route"] for r in rows})))}
        for r in rows:
            first = existing.get((r["method"], r["route"], r["direction"], r["field"], r["category"]))
            if first:
                r["first_seen"] = as_utc(first)
        upsert_replace(conn, models.classification, rows, ["tenant_id", "method", "route", "direction", "field", "category"])
    return rows


def report(tenant_id: str, route: str | None = None) -> dict:
    with db.get_engine().connect() as c:
        q = select(models.classification).where(models.classification.c.tenant_id == tenant_id)
        if route:
            q = q.where(models.classification.c.route == route)
        rows = [dict(r._mapping) for r in c.execute(q.order_by(models.classification.c.route, models.classification.c.field))]
    by_cat: dict[str, int] = {}
    endpoints: dict[tuple, dict] = {}
    for r in rows:
        by_cat[r["category"]] = by_cat.get(r["category"], 0) + 1
        e = endpoints.setdefault((r["method"], r["route"]), {"method": r["method"], "route": r["route"], "fields": []})
        e["fields"].append({"field": r["field"], "direction": r["direction"], "category": r["category"], "source": r["source"],
                            "severity": SEVERITY.get(r["category"], "low"), "first_seen": iso(r["first_seen"])})
    return {"summary": {"fields": len(rows), "endpoints": len(endpoints), "by_category": by_cat},
            "endpoints": list(endpoints.values())}


def sensitive_category(schema_leaf: dict, field_path: str) -> str | None:
    """Category of one field (used by drift to escalate unexpected sensitive data)."""
    for _p, cat, _s in categorize({"properties": {field_path.rsplit(".", 1)[-1]: schema_leaf}}):
        return cat
    return None
