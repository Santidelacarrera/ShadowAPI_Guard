"""Retention: events and the derived access graph expire; aggregates and the audit log are kept."""
from datetime import timedelta

from sqlalchemy import delete, select

from .. import db
from ..config import settings
from . import models
from .store import jloads, utcnow


def prune() -> dict:
    now = utcnow()
    out = {"events": 0, "graph": 0, "batches": 0, "hourly": 0}
    with db.get_engine().begin() as c:
        tenants = c.execute(select(models.tenants.c.id, models.tenants.c.settings)).fetchall()
        for t in tenants:
            days = jloads(t.settings, {}).get("event_retention_days") or settings.event_retention_days
            if not days:
                continue
            cut = now - timedelta(days=days)
            out["events"] += c.execute(delete(models.events).where(models.events.c.tenant_id == t.id, models.events.c.observed_at < cut)).rowcount
            out["graph"] += c.execute(delete(models.principal_objects).where(models.principal_objects.c.tenant_id == t.id,
                                                                            models.principal_objects.c.last_seen < cut)).rowcount
            out["batches"] += c.execute(delete(models.batches).where(models.batches.c.tenant_id == t.id,
                                                                    models.batches.c.received_at < cut)).rowcount
        out["hourly"] = c.execute(delete(models.hourly).where(models.hourly.c.hour < now - timedelta(days=90))).rowcount
    from . import directory
    out["sso"] = directory.purge_expired()      # expired SAML requests/assertion ids/sessions
    return out
