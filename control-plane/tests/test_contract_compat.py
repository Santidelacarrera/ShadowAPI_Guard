"""Cross-language contract check: the golden event serialised by the Go agent must pass the control plane's validation
and be ingested end to end. The fixture is owned by the Go side (detector/internal/contract/testdata/event_v1.json)."""
import json
import pathlib

import pytest

from app.saas.contract_v1 import Event
from saas_util import ref

GOLDEN = pathlib.Path(__file__).resolve().parents[2] / "detector" / "internal" / "contract" / "testdata" / "event_v1.json"


def golden() -> dict:
    return json.loads(GOLDEN.read_text(encoding="utf-8"))


def test_go_golden_event_validates_in_python():
    ev = Event.model_validate(golden())
    assert ev.schema_version == "1.0" and ev.request.route == "/api/orders/{id}" and ev.identity and ev.identity.pseudonym_key_id == "k1"


def test_every_field_of_the_go_golden_is_understood():
    """Fail if the Go side starts emitting a field the server model does not declare (the contract would be drifting silently)."""
    declared = set(Event.model_fields)
    assert set(golden()) <= declared, set(golden()) - declared


@pytest.mark.parametrize("mutation", [
    lambda d: d.__setitem__("schema_version", "2.0"),
    lambda d: d["request"]["headers"].__setitem__("authorization", "x"),
    lambda d: d["request"].__setitem__("route", "/a?x=1"),
    lambda d: d["identity"].__setitem__("principal_ref", "alice"),
])
def test_server_rejects_what_the_go_validator_rejects(mutation):
    d = golden()
    mutation(d)
    with pytest.raises(ValueError):
        Event.model_validate(d)


def test_go_golden_is_ingested(acme):
    d = golden()
    d["tenant_id"], d["agent_id"] = "acme", "agent-1"
    d["observed_at"] = "2026-01-01T00:00:00.000Z"   # fixed in the fixture; retention would reject it, so move it into range
    from saas_util import stamp
    d["observed_at"] = stamp(0)
    d["identity"]["principal_ref"] = ref("p:golden")
    r = acme.send([d])
    assert r.status_code == 202 and r.json()["accepted"] == 1 and not r.json()["rejected"], r.text
