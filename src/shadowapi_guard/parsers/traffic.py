"""Reader for captured HTTP traffic.

Accepted formats (detected from content, not from the file extension):

* a JSON array of request objects, or ``{"requests": [...]}``;
* NDJSON / JSON Lines, one request object per line;
* a HAR file (``{"log": {"entries": [...]}}``), as exported by browsers and proxies.

A request object needs ``method`` and either ``path`` or ``url``. Optional
fields: ``status`` (or ``status_code``), ``headers`` (mapping or HAR-style
list of ``{name, value}``) and ``authenticated`` (bool, overrides header
inspection). Header values are read only to decide whether credentials were
present and are then discarded.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import parse_qsl, urlsplit

from shadowapi_guard.errors import InputError
from shadowapi_guard.models import Observation

# Limit for captures that must be parsed as one JSON document (array, HAR, wrapper).
# NDJSON is streamed line by line instead, so only one line is held at a time and the
# file size is not limited; each line is (ADR 0010).
MAX_TRAFFIC_BYTES = 50 * 1024 * 1024
MAX_NDJSON_LINE_BYTES = 1024 * 1024

# Headers that carry credentials in common deployments. Scheme-specific names
# (e.g. an apiKey scheme with `in: header, name: X-Partner-Key`) are added by
# the caller from the spec.
DEFAULT_CREDENTIAL_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token"})


def load_traffic(
    path: str | Path,
    credential_headers: Iterable[str] = (),
    credential_query_params: Iterable[str] = (),
) -> list[Observation]:
    p = Path(path)
    headers = DEFAULT_CREDENTIAL_HEADERS | {h.lower() for h in credential_headers}
    query = frozenset(credential_query_params)
    try:
        if _looks_like_ndjson(p):
            return list(_stream_ndjson(p, headers, query))
        size = p.stat().st_size
        if size > MAX_TRAFFIC_BYTES:
            raise InputError(
                f"{p}: traffic file is {size} bytes, above the {MAX_TRAFFIC_BYTES} byte limit for JSON documents "
                "(NDJSON captures have no size limit)"
            )
        text = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"cannot read traffic file {p}: {exc}") from exc

    records = _records(text, p)
    return [_observation(rec, i, p, headers, query) for i, rec in enumerate(records)]


def _looks_like_ndjson(p: Path) -> bool:
    """True when the first non-blank line is, on its own, one request object.

    That is never true of a pretty-printed document (its first line is `{` or `[`) nor of
    a compact array, HAR or `{"requests": ...}` wrapper, which keep the whole-document path.
    """
    with p.open(encoding="utf-8") as fh:
        while True:
            line = fh.readline(MAX_NDJSON_LINE_BYTES + 1)
            if not line:
                return False
            if line.strip():
                break
    if len(line) > MAX_NDJSON_LINE_BYTES:
        return False
    try:
        first = json.loads(line)
    except (json.JSONDecodeError, RecursionError):
        return False
    return isinstance(first, dict) and "method" in first


def _stream_ndjson(p: Path, cred_headers: frozenset[str], cred_query: frozenset[str]) -> Iterator[Observation]:
    index = 0
    with p.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(_bounded_lines(fh, p), start=1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                raise InputError(f"{p}:{lineno}: invalid JSON: {exc.msg}") from exc
            except (RecursionError, MemoryError) as exc:
                raise InputError(f"{p}:{lineno}: line is too deeply nested or too large to parse") from exc
            yield _observation(rec, index, p, cred_headers, cred_query)
            index += 1


def _bounded_lines(fh: TextIO, p: Path) -> Iterator[str]:
    lineno = 0
    while True:
        line = fh.readline(MAX_NDJSON_LINE_BYTES + 1)
        if not line:
            return
        lineno += 1
        if len(line) > MAX_NDJSON_LINE_BYTES:
            raise InputError(f"{p}:{lineno}: line is longer than {MAX_NDJSON_LINE_BYTES} characters")
        yield line


def _records(text: str, p: Path) -> list[Any]:
    stripped = text.strip()
    if not stripped:
        return []
    try:
        doc = json.loads(stripped)
    except json.JSONDecodeError:
        return _ndjson(stripped, p)
    except (RecursionError, MemoryError) as exc:
        raise InputError(f"{p}: document is too deeply nested or too large to parse") from exc
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        log = doc.get("log")
        if isinstance(log, dict) and isinstance(log.get("entries"), list):
            return [_har_entry(e, i, p) for i, e in enumerate(log["entries"])]
        if isinstance(doc.get("requests"), list):
            return list(doc["requests"])
        if "method" in doc:  # a one-line NDJSON file is also a valid JSON object
            return [doc]
    raise InputError(f"{p}: expected a JSON array of requests, NDJSON, or a HAR file")


def _ndjson(text: str, p: Path) -> list[Any]:
    out: list[Any] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise InputError(f"{p}:{lineno}: invalid JSON: {exc.msg}") from exc
        except (RecursionError, MemoryError) as exc:
            raise InputError(f"{p}:{lineno}: line is too deeply nested or too large to parse") from exc
    return out


def _har_entry(entry: Any, i: int, p: Path) -> dict[str, Any]:
    if not isinstance(entry, dict) or not isinstance(entry.get("request"), dict):
        raise InputError(f"{p}: HAR entry {i} has no 'request' object")
    req = entry["request"]
    resp_raw = entry.get("response")
    resp: dict[str, Any] = resp_raw if isinstance(resp_raw, dict) else {}
    return {"method": req.get("method"), "url": req.get("url"), "headers": req.get("headers", []), "status": resp.get("status")}


def _observation(rec: Any, i: int, p: Path, cred_headers: frozenset[str], cred_query: frozenset[str]) -> Observation:
    where = f"{p}: request #{i + 1}"
    if not isinstance(rec, dict):
        raise InputError(f"{where}: expected an object")
    method = rec.get("method")
    if not isinstance(method, str) or not method.strip():
        raise InputError(f"{where}: missing 'method'")
    target = rec.get("path", rec.get("url"))
    if not isinstance(target, str) or not target:
        raise InputError(f"{where}: missing 'path' or 'url'")

    try:
        parts = urlsplit(target)
    except ValueError as exc:
        raise InputError(f"{where}: invalid URL {target!r}: {exc}") from exc
    path = parts.path or "/"
    if not path.startswith("/"):
        raise InputError(f"{where}: path must start with '/': {target!r}")
    params = tuple(sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}))

    status = _status(rec.get("status", rec.get("status_code")))

    auth = rec.get("authenticated")
    if isinstance(auth, bool):
        has_creds = auth
    else:
        names = _header_names(rec.get("headers"))
        has_creds = bool(names & cred_headers) or bool(set(params) & cred_query)

    return Observation(
        method=method.strip().upper(),
        path=path,
        status=status,
        query_params=params,
        has_credentials=has_creds,
        index=i,
    )


def _status(raw: Any) -> int | None:
    # Some exporters write the status as a string ("200"); HAR uses 0 for "no response".
    if isinstance(raw, str) and raw.strip().isdigit():
        raw = int(raw.strip())
    if isinstance(raw, int) and not isinstance(raw, bool) and 100 <= raw <= 599:
        return raw
    return None


def _header_names(headers: Any) -> set[str]:
    if isinstance(headers, Mapping):
        return {str(k).lower() for k, v in headers.items() if v not in (None, "")}
    if isinstance(headers, list):  # HAR style
        return {str(h["name"]).lower() for h in headers if isinstance(h, dict) and "name" in h and h.get("value") not in (None, "")}
    return set()
