"""Small persistence helpers shared by the SaaS modules (SQLAlchemy Core, PostgreSQL or SQLite)."""
import json
from datetime import datetime, timezone
from typing import Any, overload

from sqlalchemy import Table, and_, or_, select
from sqlalchemy.engine import Connection

from .. import db
from . import models


UPSERT_CHUNK = 1000
PAIR_CHUNK = 500


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@overload
def as_utc(dt: datetime) -> datetime: ...


@overload
def as_utc(dt: None) -> None: ...


def as_utc(dt: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; everything we store is UTC."""
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    d = as_utc(dt)
    return d.isoformat().replace("+00:00", "Z") if d else None


def parse_ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)


def jloads(s: str | None, default: Any) -> Any:
    try:
        return json.loads(s) if s else default
    except ValueError:
        return default


def audit(tenant_id: str | None, actor: str, action: str, target: str = "", detail: dict | None = None) -> None:
    with db.get_engine().begin() as c:
        c.execute(models.audit_log.insert().values(tenant_id=tenant_id, actor=actor[:160], action=action, target=target[:256],
                                                   detail=json.dumps(detail or {}, sort_keys=True), ts=utcnow()))


def upsert_replace(conn: Connection, table: Table, rows: list[dict], keys: list[str]) -> None:
    """Insert or fully replace rows identified by `keys` (dialect-aware)."""
    if not rows:
        return
    # One multi-row statement per chunk (a single round trip) instead of executemany: on PostgreSQL the difference
    # is an order of magnitude. Chunks stay far below the 65 535 bind-parameter limit.
    for i in range(0, len(rows), UPSERT_CHUNK):
        stmt = db._insert(table).values(rows[i:i + UPSERT_CHUNK])
        set_ = {c.name: stmt.excluded[c.name] for c in table.columns if c.name not in keys and not c.primary_key}
        conn.execute(stmt.on_conflict_do_update(index_elements=keys, set_=set_) if set_ else stmt.on_conflict_do_nothing())


def key_filter(table: Table, keys: list[str], values: list[tuple]):
    """WHERE (k1=.. AND k2=..) OR ... for a set of composite keys."""
    return or_(*[and_(*[table.c[k] == v for k, v in zip(keys, vals, strict=True)]) for vals in values])


def load_for_update(conn: Connection, table: Table, keys: list[str], values: list[tuple], tenant_id: str) -> dict[tuple, dict]:
    """Read existing rows for the given composite keys, locking them on PostgreSQL (ignored on SQLite)."""
    if not values:
        return {}
    out: dict[tuple, dict] = {}
    for i in range(0, len(values), 200):
        chunk = values[i:i + 200]
        q = select(table).where(table.c.tenant_id == tenant_id, key_filter(table, keys, chunk)).with_for_update()
        for r in conn.execute(q):
            m = dict(r._mapping)
            out[tuple(m[k] for k in keys)] = m
    return out


def get_tenant(tenant_id: str) -> dict | None:
    with db.get_engine().connect() as c:
        r = c.execute(select(models.tenants).where(models.tenants.c.id == tenant_id)).first()
    return dict(r._mapping) if r else None


def tenant_settings(tenant: dict) -> dict:
    base = {"store_body_samples": False, "bola_ignore_principals": [], "event_retention_days": None}
    base.update(jloads(tenant.get("settings"), {}))
    return base
