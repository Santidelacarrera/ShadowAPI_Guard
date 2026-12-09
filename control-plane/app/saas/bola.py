"""Phase 5: behavioural BOLA/IDOR engine over the principal -> route -> object access graph.

Input is the pseudonymous telemetry of the agent (`principal_ref`, `object_refs`, status codes,
the agent's local rule verdict). The engine keeps the graph in `saas_principal_objects` and
scores each (principal, route) pair from independent signals:

  agent_rule_violation   the agent's local ownership rule fired (JWT claim vs path parameter)
  ownership_conflict     a principal obtained a 2xx on an object that so far only another principal used
  enumeration            many distinct objects of one route in a short window
  probing                a high share of denied/not-found answers in the window

Output has three levels, deliberately separate (a correlation alone is not a vulnerability):
  indication  anomalous behaviour (score >= 25)
  evidence    a *successful* cross-principal access signal plus corroboration
  confirmed   set only by a human analyst or by a verified red-team finding, never by this engine

Pseudonymous references are keyed hashes, so they cannot reveal id *order*; sequential-enumeration
patterns are therefore approximated by breadth (distinct objects) and by denial ratio.
"""
import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, tuple_
from sqlalchemy.engine import Connection

from . import models
from .inventory import Obs
from .store import PAIR_CHUNK, as_utc, jloads, upsert_replace

WINDOW = timedelta(minutes=10)
ENUM_MIN = 10            # distinct objects in the window
ENUM_STRONG = 25
PROBE_MIN_ATTEMPTS = 5
PROBE_RATIO = 0.5
OWNER_MIN_HITS = 3       # successful accesses by a single principal before an object counts as "owned"
SHARED_ROUTE_RATIO = 0.3 # >= 30% of a route's objects used by 2+ principals => shared resource, no ownership signal
SHARED_MIN_OBJECTS = 10
W_RULE, W_OWNER, W_ENUM, W_ENUM_STRONG, W_PROBE = 40, 35, 15, 35, 20   # enumeration alone needs breadth >= ENUM_STRONG to reach 25
LEVEL_ORDER = {"indication": 1, "evidence": 2, "confirmed": 3}
UNATTRIBUTED = "unattributed"


def _ok(status: int | None) -> bool:
    return status is not None and 200 <= status < 300


def _denied(status: int | None) -> bool:
    return status in (401, 403, 404)


@dataclass
class _Group:
    principal: str
    route: str
    last: datetime | None = None
    rule_violations: int = 0
    ok_access: int = 0
    conflicts: int = 0
    events: int = 0


def _window_values(wins: dict[tuple[str, str], datetime]):
    """A derived table (principal, route, ws) to join against: every candidate keeps its OWN window. UNION ALL of literal rows,
    because `VALUES ... AS t(col, ...)` is not portable to SQLite."""
    from sqlalchemy import DateTime, String, literal, select as sel, union_all
    rows = [sel(literal(p, String).label("principal"), literal(r, String).label("route"), literal(ws, DateTime(timezone=True)).label("ws"))
            for (p, r), ws in wins.items()]
    return union_all(*rows).subquery("cand")


def _distinct_objects(conn: Connection, tenant_id: str, wins: dict[tuple[str, str], datetime]) -> dict[tuple[str, str], int]:
    """Distinct objects each (principal, route) touched since its own window start."""
    from sqlalchemy import and_
    out: dict[tuple[str, str], int] = {}
    po, items = models.principal_objects, list(wins.items())
    for i in range(0, len(items), PAIR_CHUNK):
        v = _window_values(dict(items[i:i + PAIR_CHUNK]))
        q = select(po.c.principal_ref, po.c.route, func.count().label("n")).select_from(
            po.join(v, and_(po.c.principal_ref == v.c.principal, po.c.route == v.c.route, po.c.last_seen >= v.c.ws))
        ).where(po.c.tenant_id == tenant_id).group_by(po.c.principal_ref, po.c.route)
        for r in conn.execute(q):
            out[(r.principal_ref, r.route)] = r.n
    return out


def _attempts_and_denials(conn: Connection, tenant_id: str, wins: dict[tuple[str, str], datetime]) -> dict[tuple[str, str], tuple[int, int]]:
    """(attempts, denied) of each (principal, route) since its own window start, from the stored events."""
    from sqlalchemy import and_, case
    out: dict[tuple[str, str], tuple[int, int]] = {}
    ev, items = models.events, list(wins.items())
    for i in range(0, len(items), PAIR_CHUNK):
        v = _window_values(dict(items[i:i + PAIR_CHUNK]))
        q = select(ev.c.principal_ref, ev.c.route, func.count().label("n"),
                   func.sum(case((ev.c.status.in_((401, 403, 404)), 1), else_=0)).label("d")).select_from(
            ev.join(v, and_(ev.c.principal_ref == v.c.principal, ev.c.route == v.c.route, ev.c.observed_at >= v.c.ws))
        ).where(ev.c.tenant_id == tenant_id).group_by(ev.c.principal_ref, ev.c.route)
        for r in conn.execute(q):
            out[(r.principal_ref, r.route)] = (int(r.n), int(r.d or 0))
    return out


def _shared_route(conn: Connection, tenant_id: str, route: str) -> bool:
    po = models.principal_objects
    per_obj = select(po.c.object_ref, func.count(func.distinct(po.c.principal_ref)).label("n")) \
        .where(po.c.tenant_id == tenant_id, po.c.route == route, po.c.ok_hits > 0).group_by(po.c.object_ref).limit(500).subquery()
    rows = conn.execute(select(per_obj.c.n)).fetchall()
    total, shared = len(rows), sum(1 for r in rows if r.n >= 2)
    return total >= SHARED_MIN_OBJECTS and shared / total >= SHARED_ROUTE_RATIO


def analyse(conn: Connection, tenant_id: str, obs: list[Obs], ignore: set[str]) -> list[dict]:
    """Update the access graph with `obs` (events already stored) and upsert incidents. Returns changed incidents."""
    po, ev = models.principal_objects, models.events
    groups: dict[tuple[str, str], _Group] = {}
    access: dict[tuple[str, str, str], dict] = {}
    for o in obs:
        principal = o.principal_ref or UNATTRIBUTED
        if principal in ignore:
            continue
        g = groups.setdefault((principal, o.route), _Group(principal, o.route))
        g.events += 1
        g.last = max(g.last, o.observed_at) if g.last else o.observed_at
        if o.local_bola and o.local_bola.get("violation") and _ok(o.status if o.status is not None else 200):
            g.rule_violations += 1
        if o.principal_ref:
            for ref in o.object_refs:
                a = access.setdefault((principal, o.route, ref), {"hits": 0, "ok": 0, "denied": 0, "first": o.observed_at, "last": o.observed_at})
                a["hits"] += 1
                a["ok"] += 1 if _ok(o.status) else 0
                a["denied"] += 1 if _denied(o.status) else 0
                a["first"], a["last"] = min(a["first"], o.observed_at), max(a["last"], o.observed_at)
                if _ok(o.status):
                    g.ok_access += 1
    if not groups:
        return []

    shared_cache: dict[str, bool] = {}

    def is_shared(route: str) -> bool:
        if route not in shared_cache:
            shared_cache[route] = _shared_route(conn, tenant_id, route)
        return shared_cache[route]

    # ---- ownership conflicts: look at who else used these objects *before* this batch ---------------------------------
    conflicts: dict[tuple[str, str], int] = {}
    if access:
        # exact (route, object) pairs: `route IN (...) AND object IN (...)` would scan the cross product
        pairs = sorted({(r, x) for _, r, x in access})
        before: dict[tuple[str, str], dict[str, int]] = {}
        existing: dict[tuple[str, str, str], Any] = {}
        for i in range(0, len(pairs), PAIR_CHUNK):
            for r in conn.execute(select(po).where(po.c.tenant_id == tenant_id, tuple_(po.c.route, po.c.object_ref).in_(pairs[i:i + PAIR_CHUNK]))):
                before.setdefault((r.route, r.object_ref), {})[r.principal_ref] = r.ok_hits
                existing[(r.principal_ref, r.route, r.object_ref)] = r
        for (principal, route, ref), a in access.items():
            if a["ok"] == 0:
                continue
            others = {p: n for p, n in before.get((route, ref), {}).items() if p != principal}
            mine = before.get((route, ref), {}).get(principal, 0)
            owners = [p for p, n in others.items() if n >= OWNER_MIN_HITS]
            if len(others) == len(owners) == 1 and mine == 0:
                if not is_shared(route):
                    conflicts[(principal, route)] = conflicts.get((principal, route), 0) + 1
        # ---- persist the graph ------------------------------------------------------------------------------------------
        keys = list(access)
        rows = []
        for (principal, route, ref) in keys:
            a, old = access[(principal, route, ref)], existing.get((principal, route, ref))
            rows.append({"tenant_id": tenant_id, "principal_ref": principal, "route": route, "object_ref": ref,
                         "first_seen": as_utc(old.first_seen) if old else a["first"],
                         "last_seen": max(as_utc(old.last_seen), a["last"]) if old else a["last"],
                         "hits": (old.hits if old else 0) + a["hits"], "ok_hits": (old.ok_hits if old else 0) + a["ok"],
                         "denied_hits": (old.denied_hits if old else 0) + a["denied"]})
        upsert_replace(conn, po, rows, ["tenant_id", "principal_ref", "route", "object_ref"])

    # ---- score each (principal, route) -------------------------------------------------------------------------------
    # Two aggregated queries bound, from above, what each group could reach (a window wider than any group's own window
    # can only count MORE), so groups that cannot score are skipped without further queries; candidates are then
    # re-checked exactly. The skip is exact: enumeration needs >= ENUM_MIN objects and probing needs >= 3 denials.
    changed: list[dict] = []
    live = [g for g in groups.values() if g.last is not None]
    if not live:
        return changed
    min_ws = min(as_utc(g.last) for g in live if g.last is not None) - WINDOW
    group_pairs = sorted({(g.principal, g.route) for g in live})
    objs_upper: dict[tuple[str, str], int] = {}
    denied_upper: dict[tuple[str, str], int] = {}
    for i in range(0, len(group_pairs), PAIR_CHUNK):
        chunk = group_pairs[i:i + PAIR_CHUNK]
        for r in conn.execute(select(po.c.principal_ref, po.c.route, func.count().label("n")).where(
                po.c.tenant_id == tenant_id, tuple_(po.c.principal_ref, po.c.route).in_(chunk), po.c.last_seen >= min_ws)
                .group_by(po.c.principal_ref, po.c.route)):
            objs_upper[(r.principal_ref, r.route)] = r.n
        for r in conn.execute(select(ev.c.principal_ref, ev.c.route, func.count().label("n")).where(
                ev.c.tenant_id == tenant_id, tuple_(ev.c.principal_ref, ev.c.route).in_(chunk), ev.c.observed_at >= min_ws,
                ev.c.status.in_((401, 403, 404))).group_by(ev.c.principal_ref, ev.c.route)):
            denied_upper[(r.principal_ref, r.route)] = r.n
    # Which groups can possibly score? Decided up front so the exact re-checks run as TWO batched queries instead of two per
    # candidate (profiled on PostgreSQL: the per-candidate round trips were ~45 % of the analysis time).
    candidates: dict[tuple[str, str], tuple[bool, bool]] = {}
    for (principal, route), g in groups.items():
        g.conflicts = conflicts.get((principal, route), 0)
        if g.last is None:
            continue
        key = (principal, route)
        could_enumerate = objs_upper.get(key, 0) >= ENUM_MIN
        could_probe = denied_upper.get(key, 0) >= 3 and principal != UNATTRIBUTED
        if g.rule_violations or g.conflicts or could_enumerate or could_probe:
            candidates[key] = (could_enumerate, could_probe)
    window_start: dict[tuple[str, str], datetime] = {}
    for ck in candidates:
        last = groups[ck].last
        if last is not None:
            window_start[ck] = as_utc(last) - WINDOW
    distinct_by = _distinct_objects(conn, tenant_id, {k: window_start[k] for k, (e, _) in candidates.items() if e})
    attempts_by = _attempts_and_denials(conn, tenant_id, {k: window_start[k] for k, (_, pr) in candidates.items() if pr})
    for (principal, route), g in groups.items():
        key = (principal, route)
        if key not in candidates:
            continue
        could_enumerate, could_probe = candidates[key]
        distinct = distinct_by.get(key, 0) if could_enumerate else 0
        attempts, denied = attempts_by.get(key, (0, 0)) if could_probe else (0, 0)
        signals: dict[str, object] = {}
        score = 0
        if g.rule_violations:
            signals["agent_rule_violation"] = g.rule_violations
            score += W_RULE
        if g.conflicts:
            signals["ownership_conflict"] = g.conflicts
            score += W_OWNER
        if distinct >= ENUM_MIN and not is_shared(route):     # browsing a shared catalogue is not enumeration
            signals["enumeration"] = distinct
            score += W_ENUM_STRONG if distinct >= ENUM_STRONG else W_ENUM
        if attempts >= PROBE_MIN_ATTEMPTS and denied / attempts >= PROBE_RATIO:
            signals["probing"] = {"attempts": attempts, "denied": denied}
            score += W_PROBE
        if score < 25:
            continue
        hard = "agent_rule_violation" in signals or "ownership_conflict" in signals
        old = conn.execute(select(models.incidents).where(models.incidents.c.tenant_id == tenant_id,
                                                          models.incidents.c.principal_ref == principal,
                                                          models.incidents.c.route == route)).first()
        old_signals = jloads(old.signals, {}) if old else {}
        for k in ("agent_rule_violation", "ownership_conflict"):
            if k in signals or k in old_signals:
                signals[k] = int(signals.get(k, 0)) + int(old_signals.get(k, 0))  # type: ignore[call-overload]
        total_hard = int(signals.get("agent_rule_violation", 0)) + int(signals.get("ownership_conflict", 0))  # type: ignore[call-overload]
        level = "evidence" if hard and (score >= 60 or total_hard >= 3) else "indication"
        if old and LEVEL_ORDER[old.level] > LEVEL_ORDER[level]:
            level = old.level   # never downgrade (and never auto-confirm)
        row = {"tenant_id": tenant_id, "principal_ref": principal, "route": route, "level": level,
               "score": max(score, old.score if old else 0), "signals": json.dumps(signals, sort_keys=True),
               "first_seen": as_utc(old.first_seen) if old else g.last, "last_seen": as_utc(g.last),
               "events": (old.events if old else 0) + g.events,
               "status": old.status if old else "open", "decided_by": old.decided_by if old else None,
               "mitigation_policy_id": old.mitigation_policy_id if old else None}
        upsert_replace(conn, models.incidents, [row], ["tenant_id", "principal_ref", "route"])
        changed.append({**row, "created": old is None, "escalated": old is not None and old.level != level})
    return changed


def level_order(level: str) -> int:
    return LEVEL_ORDER.get(level, 0)
