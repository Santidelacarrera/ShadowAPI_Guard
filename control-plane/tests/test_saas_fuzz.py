"""Robustness: untrusted input must be refused cleanly (never a 500, never an exception, never a hang)."""
import json
import pathlib
import time

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from app.saas import drift, oidc, policies
from app.saas.contract_v1 import Event
from saas_util import batch, event

GOLDEN = json.loads((pathlib.Path(__file__).resolve().parents[2] / "detector" / "internal" / "contract" / "testdata" / "event_v1.json").read_text(encoding="utf-8"))

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=40),
    lambda children: st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=12), children, max_size=4), max_leaves=12)


def mutate(doc: dict, path: list[str], value) -> dict:
    out = json.loads(json.dumps(doc))
    node = out
    for k in path[:-1]:
        node = node.setdefault(k, {}) if isinstance(node, dict) else node
        if not isinstance(node, dict):
            return out
    if isinstance(node, dict):
        node[path[-1]] = value
    return out


PATHS = st.lists(st.sampled_from(["request", "response", "identity", "service", "security_metadata", "route", "method", "headers", "query_keys",
                                  "object_refs", "status_code", "principal_ref", "bola", "observed_at", "event_id", "tenant_id"]), min_size=1, max_size=3)


@settings(max_examples=300, deadline=None)
@given(PATHS, json_values)
def test_event_validation_only_ever_raises_validation_errors(path, value):
    try:
        Event.model_validate(mutate(GOLDEN, path, value))
    except ValidationError:
        pass


@settings(max_examples=200, deadline=None)
@given(st.dictionaries(st.sampled_from(["method", "route", "host", "headers", "query_keys", "object_refs", "body_size", "body_sample"]), json_values, max_size=6))
def test_request_section_fuzz(req):
    doc = json.loads(json.dumps(GOLDEN))
    doc["request"] = req
    try:
        Event.model_validate(doc)
    except ValidationError:
        pass


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=300) | st.binary(max_size=300))
def test_contract_parser_refuses_garbage_with_contract_error(raw):
    try:
        drift.parse_contract(raw)
    except drift.ContractError:
        pass


@settings(max_examples=150, deadline=None)
@given(st.dictionaries(st.text(max_size=8), json_values, max_size=5))
def test_json_documents_that_are_not_openapi_are_refused_cleanly(doc):
    try:
        drift.parse_contract(json.dumps(doc))
    except drift.ContractError:
        pass


def _refused_fast(doc, limit=3.0):
    t = time.time()
    with pytest.raises(drift.ContractError):
        drift.parse_contract(doc)
    assert time.time() - t < limit, "a hostile document must be refused quickly, not after burning CPU"


VALID_PATHS = "paths:\n\n  /a:\n    get:\n      responses:\n        '200': {description: ok}\n"


def test_yaml_alias_bomb_is_refused_fast():
    """'Billion laughs': a few hundred bytes of aliases that expand exponentially when walked. The rest of the document is valid."""
    levels = ["a: &a [x, x, x, x, x, x, x, x, x]"]
    for prev, cur in zip("abcdefghi", "bcdefghij"):
        levels.append(f"{cur}: &{cur} [{', '.join(['*' + prev] * 9)}]")
    bomb = "openapi: 3.0.0\n" + VALID_PATHS + "x-bomb:\n  " + "\n  ".join(levels) + "\n"
    assert len(bomb) < 2000
    _refused_fast(bomb)


def test_ref_expansion_bomb_is_refused_fast():
    """Schemas that $ref each other with high fan-out: a ~100 KB document whose expansion (fan-out squared even within the depth limit) is capped by the node budget."""
    schemas = {f"S{i}": {"type": "object", "properties": {f"p{j}": {"$ref": f"#/components/schemas/S{i + 1}"} for j in range(700)}} for i in range(4)}
    schemas["S4"] = {"type": "string"}
    doc = {"openapi": "3.0.0", "paths": {"/a": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/S0"}}}}}}}}, "components": {"schemas": schemas}}
    _refused_fast(json.dumps(doc))


def test_deeply_nested_documents_are_refused_not_crashed():
    _refused_fast("[" * 20000 + "]" * 20000)
    _refused_fast(json.dumps({"openapi": "3.0.0", "paths": json.loads("{" + '"a":{' * 300 + "}" * 301)}))
    _refused_fast("openapi: 3.0.0\n" + VALID_PATHS + "x:\n" + "".join("  " * i + "- \n" for i in range(1, 100)))


def test_a_legitimate_contract_with_shared_refs_is_still_accepted():
    schemas = {"User": {"type": "object", "properties": {"id": {"type": "integer"}, "friend": {"$ref": "#/components/schemas/Friend"}}},
               "Friend": {"type": "object", "properties": {"name": {"type": "string"}}}}
    doc = {"openapi": "3.0.0", "paths": {f"/r{i}": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/User"}}}}}}} for i in range(200)}, "components": {"schemas": schemas}}
    assert len(drift.parse_contract(json.dumps(doc))) == 200


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=400))
def test_oidc_never_raises_on_arbitrary_tokens(body):
    cfg = {"enabled": True, "issuer": "https://i.example", "audience": "a", "jwks_url": "https://i.example/j", "role_claim": "groups", "role_map": {"g": "admin"}}
    assert oidc.authenticate(cfg, "eyJ" + body) is None
    assert oidc.authenticate(cfg, "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ." + body + ".x") is None


@settings(max_examples=400, deadline=None)
@given(st.sampled_from(["block_route", "block_principal", "rate_limit", "mask_field", "other"]), json_values)
def test_policy_specs_only_raise_policy_errors(kind, spec):
    try:
        policies.validate_spec(kind, spec if isinstance(spec, dict) else {"x": spec})
    except policies.PolicyError:
        pass


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.binary(max_size=2000) | json_values.map(lambda v: json.dumps(v).encode()))
def test_ingest_endpoint_never_answers_5xx_to_arbitrary_bodies(acme_fixed, body):
    r = acme_fixed.client.post("/v1/events", content=body, headers=acme_fixed.agent)
    assert r.status_code < 500, (r.status_code, body[:80])


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.lists(st.fixed_dictionaries({}, optional={"method": json_values, "route": json_values, "headers": json_values,
                                                      "query_keys": json_values, "object_refs": json_values, "response": json_values,
                                                      "identity": json_values, "observed_at": json_values}), min_size=1, max_size=5))
def test_ingest_with_structurally_valid_batches_and_hostile_events(acme_fixed, hostile):
    events = []
    for h in hostile:
        e = event("acme", "agent-1")
        for k, v in h.items():
            if k in ("method", "route", "headers", "query_keys", "object_refs"):
                e["request"][k] = v
            else:
                e[k] = v
        events.append(e)
    r = acme_fixed.send(events)
    assert r.status_code < 500 and (r.status_code != 202 or r.json()["accepted"] + r.json()["rejected_count"] == len(events))


@pytest.fixture()
def acme_fixed(acme):
    return acme


def test_a_batch_with_one_hostile_event_still_stores_the_good_ones(acme):
    bad = event("acme", "agent-1")
    bad["request"]["route"] = "/x" + "\x00" * 3
    r = acme.send([event("acme", "agent-1", route="/ok"), bad])
    assert r.status_code == 202 and r.json()["accepted"] == 1 and r.json()["rejected_count"] == 1


def test_unicode_and_control_characters_do_not_break_ingest(acme):
    for route in ("/ünï/cödé", "/‮/rtl", "/emoji/😀", "/a%00b", "/" + "x" * 2048):
        r = acme.send([event("acme", "agent-1", route=route)])
        assert r.status_code < 500, route
    assert acme.post("/inventory/accepted", {"route": "/x"}, role="analyst").status_code == 201
    assert batch("t", "a", [])["events"] == []
