"""Read models for the dashboard (Phase 10): incident feed + timeline, overview KPIs, security report.
Everything here is computed from tenant-scoped tables and returns plain JSON shaped for the UI."""
from datetime import timedelta

from sqlalchemy import func, select

from .. import db
from . import analysis, classify, drift, inventory, models, plans, policies
from ..config import settings
from .bola import LEVEL_ORDER
from .store import as_utc, iso, jloads, utcnow

LEVEL_LABEL = {"indication": "Indicio de anomalía", "evidence": "Evidencia técnica", "confirmed": "Vulnerabilidad confirmada"}
LEVEL_TONE = {"indication": "amber", "evidence": "orange", "confirmed": "red"}


def _incident_out(r: dict, with_mitigation: bool = True) -> dict:
    mitigation = None
    if with_mitigation and r["mitigation_policy_id"]:
        pol = [p for p in policies.list_policies(r["tenant_id"]) if p["policy_id"] == r["mitigation_policy_id"]]
        if pol:
            p = pol[0]
            mitigation = {"policy_id": p["policy_id"], "version": p["version"], "kind": p["kind"], "mode": p["mode"],
                          "status": p["status"], "state": p["effective_state"], "expires_at": p["expires_at"], "agents": p["agents"],
                          "note": "enforced=true only when an agent reported an inline enforcement path; passive agents report monitoring_only"}
    return {"id": r["id"], "principal_ref": r["principal_ref"], "route": r["route"], "level": r["level"],
            "level_label": LEVEL_LABEL[r["level"]], "tone": LEVEL_TONE[r["level"]], "score": r["score"],
            "signals": jloads(r["signals"], {}), "first_seen": iso(r["first_seen"]), "last_seen": iso(r["last_seen"]),
            "events": r["events"], "status": r["status"], "decided_by": r["decided_by"], "mitigation": mitigation}


def list_incidents(tenant_id: str, level: str | None = None, status: str | None = None, limit: int = 100) -> dict:
    q = select(models.incidents).where(models.incidents.c.tenant_id == tenant_id)
    if level:
        q = q.where(models.incidents.c.level == level)
    if status:
        q = q.where(models.incidents.c.status == status)
    with db.get_engine().connect() as c:
        rows = [dict(r._mapping) for r in c.execute(q.order_by(models.incidents.c.last_seen.desc()).limit(limit))]
    items = [_incident_out(r) for r in rows]
    items.sort(key=lambda i: i["last_seen"] or "", reverse=True)
    items.sort(key=lambda i: -LEVEL_ORDER[i["level"]])      # stable: most severe first, newest first within a level
    return {"summary": {"total": len(items), **{lv: sum(1 for i in items if i["level"] == lv) for lv in LEVEL_ORDER}}, "items": items}


def incident_detail(tenant_id: str, incident_id: int, timeline_limit: int = 200) -> dict | None:
    with db.get_engine().connect() as c:
        r = c.execute(select(models.incidents).where(models.incidents.c.tenant_id == tenant_id, models.incidents.c.id == incident_id)).first()
        if not r:
            return None
        ev_rows = [] if r.principal_ref == "unattributed" else c.execute(
            select(models.events.c.event_id, models.events.c.observed_at, models.events.c.method, models.events.c.status,
                   models.events.c.payload).where(models.events.c.tenant_id == tenant_id, models.events.c.principal_ref == r.principal_ref,
                                                  models.events.c.route == r.route).order_by(models.events.c.observed_at.desc())
            .limit(timeline_limit)).fetchall()
    timeline = []
    for e in reversed(ev_rows):
        payload = jloads(e.payload, {})
        refs = [o["ref"][:8] for o in payload.get("request", {}).get("object_refs", [])]
        bola = (payload.get("security_metadata") or {}).get("bola")
        timeline.append({"event_id": e.event_id, "at": iso(e.observed_at), "method": e.method, "status": e.status,
                         "object": refs[0] if refs else None, "outcome": ("granted" if e.status and 200 <= e.status < 300 else
                                                                         "denied" if e.status in (401, 403, 404) else "unknown"),
                         "local_rule_violation": bool(bola and bola.get("violation")),
                         "tone": "red" if (bola and bola.get("violation")) else "amber" if e.status in (401, 403, 404) else "slate"})
    return {**_incident_out(dict(r._mapping)), "timeline": timeline}


def decide_incident(tenant_id: str, incident_id: int, decision: str, actor: str) -> bool:
    from sqlalchemy import update
    level, status = {"confirm": ("confirmed", "confirmed"), "dismiss": (None, "dismissed"), "reopen": (None, "open")}[decision]
    values: dict = {"status": status, "decided_by": actor[:128]}
    if level:
        values["level"] = level
    with db.get_engine().begin() as c:
        return c.execute(update(models.incidents).where(models.incidents.c.tenant_id == tenant_id,
                                                        models.incidents.c.id == incident_id).values(**values)).rowcount > 0


def overview(tenant_id: str, plan: str) -> dict:
    now = utcnow()
    since = (now - timedelta(hours=23)).replace(minute=0, second=0, microsecond=0)
    with db.get_engine().connect() as c:
        hours = {as_utc(r.hour): (r.events, r.errors) for r in c.execute(
            select(models.hourly).where(models.hourly.c.tenant_id == tenant_id, models.hourly.c.hour >= since))}
        total_events = c.execute(select(func.count()).select_from(models.events).where(models.events.c.tenant_id == tenant_id)).scalar_one()
        agents = c.execute(select(models.agents).where(models.agents.c.tenant_id == tenant_id, models.agents.c.status == "active")).fetchall()
        open_inc = c.execute(select(models.incidents.c.level, func.count()).where(
            models.incidents.c.tenant_id == tenant_id, models.incidents.c.status == "open").group_by(models.incidents.c.level)).fetchall()
        usage = c.execute(select(models.usage.c.events).where(models.usage.c.tenant_id == tenant_id,
                                                              models.usage.c.period == now.strftime("%Y-%m"))).scalar() or 0
    series = []
    for i in range(24):
        h = since + timedelta(hours=i)
        ev, er = hours.get(h, (0, 0))
        series.append({"hour": iso(h), "events": ev, "errors": er})
    inv = inventory.list_items(tenant_id)
    findings = drift.list_findings(tenant_id, status="open", limit=1000) if plans.has_feature(plan, "spec_drift") else None
    cls = classify.report(tenant_id)
    limit = plans.get(plan).monthly_events
    return {
        "events": {"stored": total_events, "last_24h": sum(s["events"] for s in series), "series_24h": series},
        "inventory": inv["summary"],
        "incidents": {lv: next((n for level, n in open_inc if level == lv), 0) for lv in LEVEL_ORDER},
        "drift": (findings["summary"] if findings else None),
        "data_protection": cls["summary"],
        "agents": {"active": len(agents), "online": sum(1 for a in agents if a.last_seen is not None and now - as_utc(a.last_seen) < timedelta(minutes=5)),
                   "passive": sum(1 for a in agents if a.mode == "passive"), "proxy": sum(1 for a in agents if a.mode == "proxy")},
        "usage": {"events": usage, "limit": limit, "utilisation": None if not limit else round(usage / limit, 4)},
        "plan": plan,
        "analysis": {"mode": settings.analysis_mode, **analysis.backlog(tenant_id)},
    }


def posture(ov: dict) -> dict:
    """Transparent posture score: starts at 100 and subtracts documented penalties (no hidden model)."""
    pen = {"shadow_apis": min(ov["inventory"]["shadow"] * 5, 25),
           "bola_evidence": min(ov["incidents"]["evidence"] * 10 + ov["incidents"]["confirmed"] * 20, 40),
           "bola_indications": min(ov["incidents"]["indication"] * 2, 10)}
    d = ov.get("drift") or {}
    by_sev = d.get("by_severity", {}) if d else {}
    pen["drift_critical"] = min(by_sev.get("critical", 0) * 10, 30)
    pen["drift_high"] = min(by_sev.get("high", 0) * 3, 15)
    return {"score": max(0, 100 - sum(pen.values())), "penalties": pen}


def security_report(tenant_id: str, plan: str) -> dict:
    ov = overview(tenant_id, plan)
    return {"generated_at": iso(utcnow()), "tenant_id": tenant_id, "posture": posture(ov), "overview": ov,
            "top_incidents": list_incidents(tenant_id, status="open", limit=10)["items"],
            "top_drift": (drift.list_findings(tenant_id, limit=10)["items"] if plans.has_feature(plan, "spec_drift") else []),
            "shadow_apis": [i for i in inventory.list_items(tenant_id, classification="shadow")["items"]][:20],
            "sensitive_data": classify.report(tenant_id)}


def report_markdown(rep: dict) -> str:
    ov, p = rep["overview"], rep["posture"]
    lines = [f"# Security report — {rep['tenant_id']}", f"Generated: {rep['generated_at']}", "",
             f"**Posture score: {p['score']}/100**  (penalties: {p['penalties']})", "",
             "## Inventory", f"- Endpoints observed: {ov['inventory']['total']}  (shadow: {ov['inventory']['shadow']}, documented: {ov['inventory']['documented']})",
             "", "## BOLA/IDOR", f"- Indications: {ov['incidents']['indication']}  Technical evidence: {ov['incidents']['evidence']}  Confirmed: {ov['incidents']['confirmed']}", ""]
    for i in rep["top_incidents"]:
        lines.append(f"- [{i['level_label']}] {i['route']} score {i['score']} signals {list(i['signals'])}")
    lines += ["", "## Specification drift"]
    for f in rep["top_drift"]:
        lines.append(f"- [{f['severity']}] {f['kind']} {f['method']} {f['route']} {f['field']}".rstrip())
    lines += ["", "## Shadow APIs"] + [f"- {s['method']} {s['route']} ({s['hits']} hits)" for s in rep["shadow_apis"]]
    return "\n".join(lines) + "\n"
