"""Project configuration file (``.shadowapi-guard.yml``), merged with command-line flags.

The file holds the options a team wants every run to use, so CI and local runs agree::

    fail_on: medium
    baseline: .shadowapi-baseline.json      # relative to this file
    disable: [SAG006]
    severity: {SAG007: low}
    credential_headers: [X-Session-Token]
    credential_query_params: [sig]
    ignore_paths: ["/health", "/internal/metrics/*"]

Command-line flags win over the file: scalar options replace it, list options are added
to it. Unknown keys are errors, so a typo cannot silently disable a setting. See ADR 0012.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from shadowapi_guard.errors import InputError
from shadowapi_guard.models import Severity

CONFIG_NAMES = (".shadowapi-guard.yml", ".shadowapi-guard.yaml")
MAX_CONFIG_BYTES = 1024 * 1024

_LIST_KEYS = ("disable", "credential_headers", "credential_query_params", "ignore_paths")
_KNOWN_KEYS = frozenset({"fail_on", "baseline", "severity", *_LIST_KEYS})


@dataclass(frozen=True)
class Settings:
    """Effective options for one scan, after merging the config file and the flags."""

    fail_on: Severity = Severity.LOW
    baseline: Path | None = None
    disable: tuple[str, ...] = ()
    severity: Mapping[str, Severity] = field(default_factory=dict)
    credential_headers: tuple[str, ...] = ()
    credential_query_params: tuple[str, ...] = ()
    ignore_paths: tuple[str, ...] = ()
    source: str | None = None  # the config file used, if any


def find_config(start: Path) -> Path | None:
    for name in CONFIG_NAMES:
        candidate = start / name
        if candidate.is_file():
            return candidate
    return None


def load_config(path: Path) -> Settings:
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise InputError(f"{path}: config file is larger than {MAX_CONFIG_BYTES} bytes")
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"cannot read config file {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise InputError(f"{path}: config is not valid YAML: {exc}") from exc
    if doc is None:
        return Settings(source=str(path))
    if not isinstance(doc, dict):
        raise InputError(f"{path}: config must be a mapping of option names to values")
    unknown = sorted(str(k) for k in doc if k not in _KNOWN_KEYS)
    if unknown:
        raise InputError(f"{path}: unknown config key(s): {', '.join(unknown)} (known: {', '.join(sorted(_KNOWN_KEYS))})")

    lists = {key: _str_list(doc.get(key, []), f"{path}: '{key}'") for key in _LIST_KEYS}
    baseline_raw = doc.get("baseline")
    if baseline_raw is not None and not isinstance(baseline_raw, str):
        raise InputError(f"{path}: 'baseline' must be a file path")
    return Settings(
        fail_on=_severity(doc.get("fail_on", "low"), f"{path}: 'fail_on'"),
        # Relative to the config file, so the same file works from any working directory.
        baseline=(path.parent / baseline_raw) if baseline_raw else None,
        disable=lists["disable"],
        severity=parse_severity_overrides(_severity_items(doc.get("severity", {}), path), f"{path}: 'severity'"),
        credential_headers=lists["credential_headers"],
        credential_query_params=lists["credential_query_params"],
        ignore_paths=lists["ignore_paths"],
        source=str(path),
    )


def parse_severity_overrides(items: Iterable[str], where: str) -> dict[str, Severity]:
    """Parse ``RULE_ID=LEVEL`` items, e.g. ``SAG006=info``."""
    out: dict[str, Severity] = {}
    for item in items:
        rule, sep, level = item.partition("=")
        if not sep or not rule.strip() or not level.strip():
            raise InputError(f"{where}: expected RULE_ID=LEVEL, got {item!r}")
        out[rule.strip().upper()] = _severity(level.strip(), where)
    return out


def _severity_items(raw: Any, path: Path) -> list[str]:
    if not isinstance(raw, dict):
        raise InputError(f"{path}: 'severity' must map rule ids to levels, e.g. {{SAG006: info}}")
    return [f"{k}={v}" for k, v in raw.items()]


def _severity(raw: Any, where: str) -> Severity:
    if not isinstance(raw, str):
        raise InputError(f"{where}: expected one of info, low, medium, high")
    try:
        return Severity.parse(raw)
    except ValueError as exc:
        raise InputError(f"{where}: {exc}") from exc


def _str_list(raw: Any, where: str) -> tuple[str, ...]:
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or not all(isinstance(x, str) and x for x in raw):
        raise InputError(f"{where} must be a list of non-empty strings")
    return tuple(raw)
