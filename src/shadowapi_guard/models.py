"""Plain data types shared by the parsers, the rules and the reporters."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Ordered so that ``--fail-on`` can compare levels with ``>=``."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.upper()]
        except KeyError:
            choices = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {choices})") from None

    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Operation:
    """One documented ``method + path`` pair from the OpenAPI contract."""

    method: str
    path: str
    operation_id: str | None
    # Each requirement is a set of scheme names that must all be satisfied; the
    # operation is reachable if any requirement holds. An empty tuple, or a
    # requirement with no schemes (``{}`` in OpenAPI), means "no auth needed".
    security: tuple[frozenset[str], ...]
    line: int | None = None

    @property
    def is_public(self) -> bool:
        return not self.security or any(not req for req in self.security)


@dataclass(frozen=True)
class SecurityScheme:
    name: str
    type: str
    location: str | None = None  # apiKey: "header" | "query" | "cookie"
    param_name: str | None = None  # apiKey: name of the header/query/cookie
    scheme: str | None = None  # http: "bearer" | "basic" ...


@dataclass
class ApiSpec:
    """The subset of an OpenAPI document that the rules need."""

    source: str
    title: str
    version: str
    servers: list[str]
    operations: list[Operation]
    security_schemes: dict[str, SecurityScheme] = field(default_factory=dict)
    paths_line: int | None = None
    # Paths whose item is a `$ref`: documented, but with unknown operations.
    opaque_paths: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Observation:
    """One request seen in traffic, reduced to what the rules need.

    Header *values* are never kept: only whether credentials were present, so
    a capture with real tokens does not leak them into reports.
    """

    method: str
    path: str
    status: int | None
    query_params: tuple[str, ...]
    has_credentials: bool
    index: int


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    method: str
    path: str
    file: str
    line: int | None = None
    evidence: dict[str, object] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Identity of the finding across runs (ADR 0006).

        Built only from what makes it the same problem: rule, method, path template and
        the parameter or URL involved. Messages, counts and line numbers are left out so
        that new traffic or edits elsewhere in the spec do not turn it into a new finding.
        """
        key = f"{self.rule_id}|{self.method}|{self.path}|{self.evidence.get('parameter', '')}|{self.evidence.get('url', '')}"
        return hashlib.sha256(key.encode()).hexdigest()


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: Severity
    summary: str
    rationale: str
    needs_traffic: bool
