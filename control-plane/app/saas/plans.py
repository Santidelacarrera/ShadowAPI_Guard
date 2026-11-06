"""Commercial plans. Limits and feature flags are enforced centrally here; the agent has no
notion of plan or quota (the PRD forbids baking commercial limits into the collector)."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    name: str
    price_usd: int
    monthly_events: int | None          # None = contractually unlimited (fair-use applies by contract)
    max_agents: int | None
    features: frozenset[str]


_GROWTH = frozenset({"discovery", "inventory", "openapi_reconstruction", "anomaly_detection", "bola_engine",
                     "alerts", "slack", "dashboard", "agent_admin", "data_classification"})
_ENTERPRISE = _GROWTH | frozenset({"ci_integration", "spec_drift", "advanced_policies", "mitigation", "reports",
                                   "audit_export", "multi_tenant_admin", "ciso_dashboard", "sso"})

PLANS: dict[str, Plan] = {
    "growth": Plan("growth", 350, 5_000_000, 20, _GROWTH),
    "enterprise": Plan("enterprise", 1200, None, None, _ENTERPRISE),
}


def get(name: str) -> Plan:
    return PLANS.get(name, PLANS["growth"])


def has_feature(plan_name: str, feature: str) -> bool:
    return feature in get(plan_name).features
