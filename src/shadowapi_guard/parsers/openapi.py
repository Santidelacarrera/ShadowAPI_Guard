"""OpenAPI 3.x / Swagger 2.0 reader.

Only the parts the rules use are extracted: operations, their effective
security requirements, security schemes and server URLs. Path items that are a
local ``$ref`` (``#/components/pathItems/...`` or any JSON pointer in the same
document) are resolved; references to other files are not (ADR 0013).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml

from shadowapi_guard.errors import InputError
from shadowapi_guard.models import ApiSpec, Operation, SecurityScheme

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")

# Specs are user input; refuse very large files instead of loading them whole.
MAX_SPEC_BYTES = 10 * 1024 * 1024


def load_spec(path: str | Path) -> ApiSpec:
    p = Path(path)
    text = _read_text(p, MAX_SPEC_BYTES, "spec")
    doc, root_node = _parse(text, p)
    if not isinstance(doc, dict):
        raise InputError(f"{p}: expected an OpenAPI document (a mapping at the top level)")
    if "openapi" not in doc and "swagger" not in doc:
        raise InputError(f"{p}: missing 'openapi' or 'swagger' version field; is this an OpenAPI document?")
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise InputError(f"{p}: missing or invalid 'paths' object")

    paths_line, lines = _operation_lines(root_node)
    global_security = _parse_security(doc.get("security"), f"{p}: top-level security")
    operations: list[Operation] = []
    opaque_paths: list[str] = []
    for raw_path, item in paths.items():
        if not isinstance(raw_path, str) or not raw_path.startswith("/"):
            raise InputError(f"{p}: path keys must start with '/': {raw_path!r}")
        if not isinstance(item, dict):
            continue
        if "$ref" in item and not any(m in item for m in HTTP_METHODS):
            resolved = _resolve_local_ref(doc, item, f"{p}: {raw_path}")
            if resolved is None:
                # Another file: the path is documented, its methods are unknown.
                opaque_paths.append(raw_path)
                continue
            item = resolved
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            # Operation-level `security` replaces the global one entirely,
            # including `security: []`, which explicitly makes it public.
            if "security" in op:
                security = _parse_security(op["security"], f"{p}: {method.upper()} {raw_path} security")
                # Keep `security: []` distinguishable from "nothing declared":
                # it is an explicit, reviewed decision to make the operation public.
                security = security or (frozenset(),)
            else:
                security = global_security
            op_id = op.get("operationId")
            operations.append(
                Operation(
                    method=method.upper(),
                    path=raw_path,
                    operation_id=op_id if isinstance(op_id, str) else None,
                    security=security,
                    # A referenced operation is reported at its path key, where the reference is.
                    line=lines.get((raw_path, method), lines.get((raw_path, ""))),
                )
            )

    info_raw = doc.get("info")
    info: dict[str, Any] = info_raw if isinstance(info_raw, dict) else {}
    return ApiSpec(
        source=str(p),
        title=str(info.get("title", "")),
        version=str(info.get("version", "")),
        servers=_servers(doc),
        operations=operations,
        security_schemes=_security_schemes(doc),
        paths_line=paths_line,
        opaque_paths=opaque_paths,
    )


def _parse(text: str, p: Path) -> tuple[Any, yaml.Node | None]:
    """Parse JSON or YAML; return the data and, for YAML, the node tree used for line numbers."""
    try:
        if text.lstrip().startswith("{"):
            # JSON is tried first: YAML rejects valid JSON indented with tabs.
            try:
                return json.loads(text), None
            except json.JSONDecodeError:
                pass
        return yaml.safe_load(text), yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        raise InputError(f"{p}: not valid YAML/JSON: {exc}") from exc
    except (RecursionError, MemoryError) as exc:
        raise InputError(f"{p}: document is too deeply nested or too large to parse") from exc


def _read_text(p: Path, limit: int, what: str) -> str:
    try:
        size = p.stat().st_size
    except OSError as exc:
        raise InputError(f"cannot read {what} file {p}: {exc.strerror or exc}") from exc
    if size > limit:
        raise InputError(f"{p}: {what} file is {size} bytes, above the {limit} byte limit")
    try:
        return p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"cannot read {what} file {p}: {exc}") from exc


def _parse_security(value: Any, where: str) -> tuple[frozenset[str], ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise InputError(f"{where}: expected a list of security requirements")
    reqs: list[frozenset[str]] = []
    for req in value:
        if not isinstance(req, dict):
            raise InputError(f"{where}: each security requirement must be a mapping")
        reqs.append(frozenset(str(k) for k in req))
    return tuple(reqs)


def _security_schemes(doc: dict[str, Any]) -> dict[str, SecurityScheme]:
    components = doc.get("components")
    raw = components.get("securitySchemes") if isinstance(components, dict) else None
    if raw is None:
        raw = doc.get("securityDefinitions")  # Swagger 2.0
    if not isinstance(raw, dict):
        return {}
    out: dict[str, SecurityScheme] = {}
    for name, s in raw.items():
        if not isinstance(s, dict):
            continue
        out[str(name)] = SecurityScheme(
            name=str(name),
            type=str(s.get("type", "")),
            location=s.get("in") if isinstance(s.get("in"), str) else None,
            param_name=s.get("name") if isinstance(s.get("name"), str) else None,
            scheme=s.get("scheme") if isinstance(s.get("scheme"), str) else None,
        )
    return out


def _servers(doc: dict[str, Any]) -> list[str]:
    servers = doc.get("servers")
    if isinstance(servers, list):
        return [str(s["url"]) for s in servers if isinstance(s, dict) and "url" in s]
    # Swagger 2.0: rebuild a URL so the base path is handled the same way.
    host, base = doc.get("host"), doc.get("basePath")
    if isinstance(host, str) or isinstance(base, str):
        schemes = doc.get("schemes")
        scheme = schemes[0] if isinstance(schemes, list) and schemes else "https"
        return [f"{scheme}://{host or 'localhost'}{base or ''}"]
    return []


def _operation_lines(root: yaml.Node | None) -> tuple[int | None, dict[tuple[str, str], int]]:
    """Return the 1-based line of ``paths:`` and of each (path, method) key, for SARIF locations."""
    out: dict[tuple[str, str], int] = {}
    paths_key = _child_key(root, "paths")
    if paths_key is None:
        return None, out
    paths_line = paths_key[0].start_mark.line + 1
    paths_node = paths_key[1]
    if not isinstance(paths_node, yaml.MappingNode):
        return paths_line, out
    for key, item in paths_node.value:
        out[(str(key.value), "")] = key.start_mark.line + 1
        if not isinstance(item, yaml.MappingNode):
            continue
        for mkey, _ in item.value:
            if isinstance(mkey.value, str) and mkey.value in HTTP_METHODS:
                out[(str(key.value), mkey.value)] = mkey.start_mark.line + 1
    return paths_line, out


_MAX_REF_HOPS = 16


def _resolve_local_ref(doc: dict[str, Any], item: dict[str, Any], where: str) -> dict[str, Any] | None:
    """Follow a same-document ``$ref`` chain to a path item; ``None`` for references to other files.

    Sibling keys next to ``$ref`` (allowed by OpenAPI 3.1) override the referenced item.
    """
    siblings = {k: v for k, v in item.items() if k != "$ref"}
    seen: set[str] = set()
    current: Any = item
    while isinstance(current, dict) and "$ref" in current:
        ref = current["$ref"]
        if not isinstance(ref, str):
            raise InputError(f"{where}: '$ref' must be a string")
        if not ref.startswith("#"):
            return None
        if ref in seen or len(seen) >= _MAX_REF_HOPS:
            raise InputError(f"{where}: '$ref' chain loops or is longer than {_MAX_REF_HOPS} hops: {ref}")
        seen.add(ref)
        current = _json_pointer(doc, ref, where)
    if not isinstance(current, dict):
        raise InputError(f"{where}: '$ref' does not point to a path item object")
    return {**current, **siblings}


def _json_pointer(doc: Any, ref: str, where: str) -> Any:
    # RFC 6901 in a URI fragment: percent-decode, then `~1` is `/` and `~0` is `~`.
    pointer = unquote(ref[1:])
    if pointer and not pointer.startswith("/"):
        raise InputError(f"{where}: unsupported '$ref' {ref!r} (expected a JSON pointer such as #/components/pathItems/x)")
    node = doc
    for token in pointer.split("/")[1:]:
        key = token.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and key in node:
            node = node[key]
        elif isinstance(node, list) and key.isdigit() and int(key) < len(node):
            node = node[int(key)]
        else:
            raise InputError(f"{where}: '$ref' target not found: {ref}")
    return node


def _child_key(node: yaml.Node | None, name: str) -> tuple[yaml.Node, yaml.Node] | None:
    if not isinstance(node, yaml.MappingNode):
        return None
    for key, value in node.value:
        if key.value == name:
            return key, value
    return None
