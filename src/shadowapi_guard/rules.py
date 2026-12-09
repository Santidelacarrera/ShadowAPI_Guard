"""Rule catalogue and the checks behind each rule.

Every check is passive: it only reads the spec and the captured traffic.
Severities follow one principle: HIGH means "an attacker can likely use this
today", MEDIUM "a likely weakness that needs a human to confirm", LOW "hygiene",
INFO "worth knowing, not a problem by itself".
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from shadowapi_guard.matching import PathMatcher, group_path
from shadowapi_guard.models import ApiSpec, Finding, Observation, Rule, Severity

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Query parameter names that almost always carry a secret. URLs end up in
# access logs, browser history and Referer headers, so secrets there leak.
SENSITIVE_QUERY_NAMES = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "api-key",
        "auth",
        "client_secret",
        "jwt",
        "password",
        "passwd",
        "secret",
        "session",
        "sessionid",
        "token",
    }
)

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})  # noqa: S104  # nosec B104 - compared, never bound

RULES: dict[str, Rule] = {
    r.id: r
    for r in (
        Rule(
            "SAG001",
            "shadow-endpoint",
            Severity.HIGH,
            "Request observed to a path that the OpenAPI contract does not document.",
            "Undocumented endpoints escape review, testing and gateway policy; they are the classic shadow API.",
            needs_traffic=True,
        ),
        Rule(
            "SAG002",
            "undocumented-method",
            Severity.MEDIUM,
            "Documented path called with an HTTP method the contract does not list.",
            "A forgotten handler (e.g. DELETE next to a documented GET) often lacks the checks of the documented one.",
            needs_traffic=True,
        ),
        Rule(
            "SAG003",
            "unauthenticated-operation",
            Severity.MEDIUM,
            "Operation has no security requirement. HIGH for write methods; INFO/LOW when marked public on purpose (`security: []`).",
            "Public endpoints should be a deliberate choice; a missing `security` block is usually an omission.",
            needs_traffic=False,
        ),
        Rule(
            "SAG004",
            "auth-not-enforced",
            Severity.HIGH,
            "Operation requires authentication but a request without credentials got a 2xx response.",
            "The contract and the implementation disagree: the server accepted an anonymous call to a protected operation.",
            needs_traffic=True,
        ),
        Rule(
            "SAG005",
            "credentials-in-query",
            Severity.MEDIUM,
            "API key scheme or observed request puts a credential in the query string.",
            "Query strings are logged by proxies and servers and leak through Referer; credentials belong in headers.",
            needs_traffic=False,
        ),
        Rule(
            "SAG006",
            "unobserved-operation",
            Severity.INFO,
            "Documented operation never appeared in the captured traffic.",
            "Possible dead (zombie) endpoint still deployed; or simply not exercised in the capture. Informational only.",
            needs_traffic=True,
        ),
        Rule(
            "SAG007",
            "insecure-server-url",
            Severity.LOW,
            "Server URL uses plain http:// for a non-local host.",
            "Credentials and data sent to this server travel unencrypted.",
            needs_traffic=False,
        ),
    )
}


@dataclass
class Context:
    spec: ApiSpec
    traffic: list[Observation] | None
    traffic_source: str | None
    matcher: PathMatcher

    @property
    def observations(self) -> list[Observation]:
        return self.traffic or []

    def spec_finding(self, rule_id: str, message: str, method: str, path: str, line: int | None, **evidence: object) -> Finding:
        return self._finding(rule_id, RULES[rule_id].severity, message, method, path, line, evidence)

    def _finding(
        self, rule_id: str, severity: Severity, message: str, method: str, path: str, line: int | None, evidence: dict[str, object]
    ) -> Finding:
        # Findings always point into the spec: that is the file a fix goes in,
        # and the one code-scanning UIs can annotate.
        return Finding(rule_id, severity, message, method, path, self.spec.source, line, evidence)


Check = Callable[[Context], Iterable[Finding]]

# (explicitly public, write method) -> severity for SAG003.
_PUBLIC_SEVERITY = {
    (False, True): Severity.HIGH,
    (False, False): Severity.MEDIUM,
    (True, True): Severity.LOW,
    (True, False): Severity.INFO,
}


def check_shadow_and_methods(ctx: Context) -> Iterable[Finding]:
    shadow: dict[tuple[str, str], list[Observation]] = defaultdict(list)
    wrong_method: dict[tuple[str, str], list[Observation]] = defaultdict(list)
    for obs in ctx.observations:
        # 404/405 mean the server itself rejected the route: not a live endpoint.
        if obs.status in (404, 405, 501):
            continue
        template = ctx.matcher.match(obs.path)
        if template is None:
            shadow[(obs.method, group_path(ctx.matcher.strip_prefix(obs.path)))].append(obs)
            continue
        ops = ctx.matcher.operations(template)
        if not ops:  # `$ref` path item: methods unknown, nothing to compare
            continue
        if obs.method in ops or obs.method == "OPTIONS" or (obs.method == "HEAD" and "GET" in ops):
            # OPTIONS is CORS preflight and HEAD is served by GET in most frameworks.
            continue
        wrong_method[(obs.method, template)].append(obs)

    for (method, path), hits in sorted(shadow.items()):
        yield ctx.spec_finding(
            "SAG001",
            f"{method} {path} is not documented in the OpenAPI contract ({len(hits)} request(s) observed).",
            method,
            path,
            ctx.spec.paths_line,
            requests=len(hits),
            examples=_examples(hits),
            statuses=_statuses(hits),
        )
    for (method, path), hits in sorted(wrong_method.items()):
        documented = sorted(ctx.matcher.operations(path))
        op_line = next(iter(ctx.matcher.operations(path).values())).line
        yield ctx.spec_finding(
            "SAG002",
            f"{method} {path} was called but only {', '.join(documented)} is documented ({len(hits)} request(s)).",
            method,
            path,
            op_line,
            requests=len(hits),
            documented_methods=documented,
            statuses=_statuses(hits),
        )


def check_unauthenticated(ctx: Context) -> Iterable[Finding]:
    for op in ctx.spec.operations:
        if not op.is_public:
            continue
        explicit = any(not req for req in op.security)
        write = op.method in WRITE_METHODS
        # An explicit `security: []` was a reviewed decision, so it is only
        # surfaced for awareness; an omission is the likely bug.
        severity = _PUBLIC_SEVERITY[(explicit, write)]
        why = "explicitly marked public (`security: []` or `{}`)" if explicit else "no security requirement applies"
        yield ctx._finding(
            "SAG003",
            severity,
            f"{op.method} {op.path} has no authentication: {why}.",
            op.method,
            op.path,
            op.line,
            {"operation_id": op.operation_id, "explicitly_public": explicit},
        )


def check_auth_not_enforced(ctx: Context) -> Iterable[Finding]:
    hits: dict[tuple[str, str], list[Observation]] = defaultdict(list)
    for obs in ctx.observations:
        if obs.has_credentials or obs.status is None or not 200 <= obs.status < 300:
            continue
        template = ctx.matcher.match(obs.path)
        op = ctx.matcher.operations(template).get(obs.method) if template else None
        if op is not None and not op.is_public:
            hits[(op.method, op.path)].append(obs)
    for (method, path), obs_list in sorted(hits.items()):
        op = ctx.matcher.operations(path)[method]
        yield ctx.spec_finding(
            "SAG004",
            f"{method} {path} requires authentication but answered {obs_list[0].status} to {len(obs_list)} request(s) without credentials.",
            method,
            path,
            op.line,
            requests=len(obs_list),
            examples=_examples(obs_list),
        )


def check_credentials_in_query(ctx: Context) -> Iterable[Finding]:
    query_schemes = {n: s for n, s in ctx.spec.security_schemes.items() if s.type == "apiKey" and s.location == "query"}
    for name, scheme in sorted(query_schemes.items()):
        users = [op for op in ctx.spec.operations if any(name in req for req in op.security)]
        yield ctx.spec_finding(
            "SAG005",
            f"Security scheme '{name}' sends the API key in the query parameter '{scheme.param_name}' ({len(users)} operation(s) use it).",
            "*",
            "*",
            ctx.spec.paths_line,
            scheme=name,
            parameter=scheme.param_name,
        )
    if ctx.traffic is None:
        return
    seen: dict[tuple[str, str, str], int] = defaultdict(int)
    scheme_params = {s.param_name for s in query_schemes.values()}
    for obs in ctx.observations:
        for param in obs.query_params:
            # Already reported once per scheme above; avoid one finding per request.
            if param.lower() in SENSITIVE_QUERY_NAMES and param not in scheme_params:
                template = ctx.matcher.match(obs.path) or group_path(ctx.matcher.strip_prefix(obs.path))
                seen[(obs.method, template, param)] += 1
    for (method, path, param), count in sorted(seen.items()):
        yield ctx.spec_finding(
            "SAG005",
            f"{method} {path} was called with the credential-like query parameter '{param}' ({count} request(s)).",
            method,
            path,
            ctx.spec.paths_line,
            parameter=param,
            requests=count,
        )


def check_unobserved(ctx: Context) -> Iterable[Finding]:
    seen: set[tuple[str, str]] = set()
    for obs in ctx.observations:
        template = ctx.matcher.match(obs.path)
        if template is not None:
            seen.add((obs.method, template))
    for op in ctx.spec.operations:
        if (op.method, op.path) not in seen:
            yield ctx.spec_finding("SAG006", f"{op.method} {op.path} never appeared in the captured traffic.", op.method, op.path, op.line)


def check_insecure_servers(ctx: Context) -> Iterable[Finding]:
    for url in ctx.spec.servers:
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if parts.scheme == "http" and (parts.hostname or "") not in _LOCAL_HOSTS:
            yield ctx.spec_finding("SAG007", f"Server {url} uses plain HTTP.", "*", "*", None, url=url)


CHECKS: dict[str, Check] = {
    "SAG001": check_shadow_and_methods,  # also emits SAG002
    "SAG003": check_unauthenticated,
    "SAG004": check_auth_not_enforced,
    "SAG005": check_credentials_in_query,
    "SAG006": check_unobserved,
    "SAG007": check_insecure_servers,
}


def _examples(obs: list[Observation], limit: int = 3) -> list[str]:
    # Paths only, never query values: they may hold secrets or personal data.
    out: list[str] = []
    for o in obs:
        # Grouped, so identifiers or tokens embedded in paths are not echoed back.
        grouped = group_path(o.path)
        if grouped not in out:
            out.append(grouped)
        if len(out) == limit:
            break
    return out


def _statuses(obs: list[Observation]) -> list[int]:
    return sorted({o.status for o in obs if o.status is not None})
