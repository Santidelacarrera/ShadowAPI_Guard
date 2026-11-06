"""Server-side validation of the agent event contract v1 (docs/event-contract-v1.md).

Mirrors detector/internal/contract: same patterns, same limits, same forbidden headers. Unknown
fields are ignored (forward compatibility within major version 1); an unknown major is rejected."""
import re
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

ID = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")]
UUID_LC = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")]
REF = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
CORR = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:\-]{1,128}$")]

FORBIDDEN_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-csrf-token",
                     "x-xsrf-token", "x-amz-security-token", "x-forwarded-authorization"}
_HEADER = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_VERSION = re.compile(r"^(\d{1,3})\.(\d{1,3})$")
MAJOR = 1
MAX_BODY_SAMPLE = 64 * 1024


def check_version(v: str) -> str:
    m = _VERSION.match(v)
    if not m or int(m.group(1)) != MAJOR:
        raise ValueError(f"unsupported schema_version {v!r}; this endpoint accepts {MAJOR}.x")
    return v


class _Base(BaseModel):
    model_config = ConfigDict(extra="ignore")


class Service(_Base):
    name: ID | None = None
    environment: ID | None = None


class ObjectRef(_Base):
    segment: int = Field(ge=0, le=512)
    ref: REF


class Request(_Base):
    method: Annotated[str, StringConstraints(pattern=r"^[A-Z]{3,10}$")]
    host: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:\-\[\]]{1,255}$")] | None = None
    route: Annotated[str, StringConstraints(max_length=2048)]
    query_keys: list[Annotated[str, StringConstraints(min_length=1, max_length=128)]] = Field(default_factory=list, max_length=64)
    headers: dict[str, Annotated[str, StringConstraints(max_length=256)]] = Field(default_factory=dict)
    body_size: int = Field(ge=0)
    body_truncated: bool = False
    object_refs: list[ObjectRef] = Field(default_factory=list, max_length=16)
    body_sample: Annotated[str, StringConstraints(max_length=MAX_BODY_SAMPLE)] | None = None

    @field_validator("route")
    @classmethod
    def _route(cls, v: str) -> str:
        if not v.startswith("/") or re.search(r"[?#\s\x00]", v):
            raise ValueError("route must be an absolute path without query, fragment or whitespace")
        return v

    @field_validator("headers")
    @classmethod
    def _headers(cls, v: dict[str, str]) -> dict[str, str]:
        if len(v) > 32:
            raise ValueError("too many headers")
        for k in v:
            if not _HEADER.match(k) or k in FORBIDDEN_HEADERS:
                raise ValueError(f"header {k!r} is not allowed")
        return v


class Response(_Base):
    status_code: int = Field(ge=100, le=599)
    content_type: Annotated[str, StringConstraints(max_length=256)] | None = None
    body_size: int = Field(ge=0)
    body_truncated: bool = False
    body_sample: Annotated[str, StringConstraints(max_length=MAX_BODY_SAMPLE)] | None = None


class Timing(_Base):
    duration_ms: float = Field(ge=0)


class Identity(_Base):
    principal_ref: REF
    pseudonym_key_id: ID


class BOLAIndicator(_Base):
    violation: bool
    rule: str | None = Field(default=None, max_length=512)
    param: str | None = Field(default=None, max_length=128)
    claim: str | None = Field(default=None, max_length=128)
    learned: bool = False


class Security(_Base):
    sensitive_data_captured: bool = False
    credentials_in_query: bool = False
    redactions: dict[str, int] = Field(default_factory=dict)
    bola: BOLAIndicator | None = None


class Event(_Base):
    schema_version: str
    event_id: UUID_LC
    event_type: Annotated[str, StringConstraints(pattern=r"^http\.transaction$")]
    tenant_id: ID
    agent_id: ID
    observed_at: str
    request_id: CORR | None = None
    trace_id: CORR | None = None
    direction: Annotated[str, StringConstraints(pattern=r"^(inbound|outbound|unknown)$")]
    source: Annotated[str, StringConstraints(max_length=32)] | None = None
    observation_mode: Annotated[str, StringConstraints(pattern=r"^(passive|proxy)$")]
    service: Service = Field(default_factory=Service)
    request: Request
    response: Response | None = None
    timing: Timing | None = None
    identity: Identity | None = None
    security_metadata: Security = Field(default_factory=Security)

    @field_validator("schema_version")
    @classmethod
    def _v(cls, v: str) -> str:
        return check_version(v)


class BatchEnvelope(_Base):
    """The batch with events kept raw, so one invalid event does not invalidate the others."""
    schema_version: str
    batch_id: UUID_LC
    tenant_id: ID
    agent_id: ID
    sent_at: str
    events: list[dict] = Field(min_length=1)

    @field_validator("schema_version")
    @classmethod
    def _v(cls, v: str) -> str:
        return check_version(v)
