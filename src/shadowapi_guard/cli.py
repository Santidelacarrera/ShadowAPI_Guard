"""Command-line interface.

Exit codes are part of the public contract so CI pipelines can gate on them:

* ``0`` - analysis ran and nothing at or above ``--fail-on`` was found;
* ``1`` - analysis ran and found at least one such finding;
* ``2`` - usage or input error (bad flags, unreadable or malformed files).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from shadowapi_guard import __version__
from shadowapi_guard.engine import analyze
from shadowapi_guard.errors import InputError
from shadowapi_guard.models import Severity
from shadowapi_guard.parsers import load_spec, load_traffic
from shadowapi_guard.reporters import REPORTERS
from shadowapi_guard.rules import RULES

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shadowapi-guard",
        description="Detect shadow (undocumented) and unauthenticated API endpoints by comparing an OpenAPI "
        "contract with captured traffic. Fully passive: no requests are sent.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="analyze a spec and, optionally, a traffic capture")
    scan.add_argument("--spec", required=True, type=Path, help="OpenAPI 3.x or Swagger 2.0 file (YAML or JSON)")
    scan.add_argument("--traffic", type=Path, help="captured requests: JSON array, NDJSON or HAR")
    scan.add_argument("--format", choices=sorted(REPORTERS), default="console", help="output format (default: console)")
    scan.add_argument("--output", "-o", type=Path, help="write the report to this file instead of stdout")
    scan.add_argument(
        "--fail-on",
        default="low",
        choices=[s.label() for s in Severity],
        help="lowest severity that makes the exit code 1 (default: low; info findings never fail)",
    )
    scan.add_argument("--disable", action="append", default=[], metavar="RULE_ID", help="skip a rule, e.g. --disable SAG006 (repeatable)")

    sub.add_parser("rules", help="list the available rules")
    return parser


def _cmd_rules() -> int:
    for r in RULES.values():
        traffic = " (needs --traffic)" if r.needs_traffic else ""
        print(f"{r.id}  {r.name:<26} {r.severity.label():<6} {r.summary}{traffic}")
    return EXIT_OK


def _cmd_scan(args: argparse.Namespace) -> int:
    spec = load_spec(args.spec)
    traffic = None
    if args.traffic is not None:
        # Teach the traffic reader the spec's own apiKey names so captures that
        # authenticate with e.g. `X-Partner-Key` are not counted as anonymous.
        schemes = spec.security_schemes.values()
        headers = [s.param_name for s in schemes if s.type == "apiKey" and s.location == "header" and s.param_name]
        query = [s.param_name for s in schemes if s.type == "apiKey" and s.location == "query" and s.param_name]
        traffic = load_traffic(args.traffic, credential_headers=headers, credential_query_params=query)

    report = analyze(spec, traffic, str(args.traffic) if args.traffic else None, disabled=args.disable)
    rendered = REPORTERS[args.format](report)
    if args.output is not None:
        try:
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            raise InputError(f"cannot write report to {args.output}: {exc.strerror or exc}") from exc
    else:
        sys.stdout.write(rendered)
    return EXIT_FINDINGS if report.failing(Severity.parse(args.fail_on)) else EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)  # argparse exits with 2 on usage errors
    try:
        if args.command == "rules":
            return _cmd_rules()
        return _cmd_scan(args)
    except (InputError, ValueError) as exc:
        print(f"shadowapi-guard: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
