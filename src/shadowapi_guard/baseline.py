"""Baseline files: accept the findings that exist today so CI fails only on new ones.

A baseline is a JSON document listing finding fingerprints (see
:attr:`shadowapi_guard.models.Finding.fingerprint`). Rule, method and path are stored
next to each fingerprint only so that a human can review the file; matching uses the
fingerprint alone. See ADR 0009.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from shadowapi_guard import __version__
from shadowapi_guard.errors import InputError
from shadowapi_guard.models import Finding

BASELINE_VERSION = 1
# A baseline is a list of hashes; anything this large is not one.
MAX_BASELINE_BYTES = 10 * 1024 * 1024


@dataclass(frozen=True)
class Baseline:
    source: str
    fingerprints: frozenset[str]


def render_baseline(findings: Iterable[Finding]) -> str:
    entries = sorted(
        ({"fingerprint": f.fingerprint, "rule_id": f.rule_id, "method": f.method, "path": f.path} for f in findings),
        key=lambda e: (e["rule_id"], e["path"], e["method"], e["fingerprint"]),
    )
    unique = list({e["fingerprint"]: e for e in entries}.values())
    doc = {"baseline_version": BASELINE_VERSION, "tool": {"name": "shadowapi-guard", "version": __version__}, "findings": unique}
    return json.dumps(doc, indent=2) + "\n"


def load_baseline(path: str | Path) -> Baseline:
    p = Path(path)
    try:
        if p.stat().st_size > MAX_BASELINE_BYTES:
            raise InputError(f"{p}: baseline file is larger than {MAX_BASELINE_BYTES} bytes")
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"cannot read baseline file {p}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"{p}: baseline is not valid JSON: {exc.msg}") from exc
    except RecursionError as exc:
        raise InputError(f"{p}: baseline is too deeply nested") from exc
    if not isinstance(doc, dict) or doc.get("baseline_version") != BASELINE_VERSION:
        raise InputError(f"{p}: not a shadowapi-guard baseline (expected baseline_version {BASELINE_VERSION})")
    entries = doc.get("findings")
    if not isinstance(entries, list):
        raise InputError(f"{p}: baseline has no 'findings' list")
    prints: set[str] = set()
    for i, e in enumerate(entries):
        fp = e.get("fingerprint") if isinstance(e, dict) else None
        if not isinstance(fp, str) or len(fp) != 64 or any(c not in "0123456789abcdef" for c in fp):
            raise InputError(f"{p}: baseline entry {i} has no valid 'fingerprint'")
        prints.add(fp)
    return Baseline(source=str(p), fingerprints=frozenset(prints))
