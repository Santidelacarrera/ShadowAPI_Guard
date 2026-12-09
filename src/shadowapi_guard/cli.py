"""Command-line interface.

Exit codes are part of the public contract so CI pipelines can gate on them:

* ``0`` - analysis ran and nothing at or above ``--fail-on`` was found;
* ``1`` - analysis ran and found at least one such finding;
* ``2`` - usage or input error (bad flags, unreadable or malformed files).

With ``--baseline``, findings listed in the baseline file are reported as suppressed
and do not count. ``--write-baseline`` records the current findings and exits ``0``.

Options can also come from ``.shadowapi-guard.yml`` (see :mod:`shadowapi_guard.config`);
flags given on the command line win over the file.
"""

from __future__ import annotations

import argparse
import errno
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from shadowapi_guard import __version__
from shadowapi_guard.baseline import load_baseline, render_baseline
from shadowapi_guard.config import Settings, find_config, load_config, parse_severity_overrides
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
        choices=[s.label() for s in Severity],
        help="lowest severity that makes the exit code 1 (default: low, so info findings do not fail)",
    )
    scan.add_argument("--baseline", type=Path, metavar="FILE", help="ignore findings recorded in this baseline file")
    scan.add_argument("--write-baseline", type=Path, metavar="FILE", help="record the current findings as the accepted baseline and exit 0")
    scan.add_argument("--disable", action="append", default=[], metavar="RULE_ID", help="skip a rule, e.g. --disable SAG006 (repeatable)")
    scan.add_argument(
        "--severity",
        action="append",
        default=[],
        metavar="RULE_ID=LEVEL",
        help="change a rule's severity, e.g. --severity SAG006=low (repeatable)",
    )
    scan.add_argument(
        "--ignore-path",
        action="append",
        default=[],
        metavar="PATTERN",
        help="drop findings whose path matches this glob, e.g. '/internal/*' (repeatable)",
    )
    scan.add_argument(
        "--credential-header",
        action="append",
        default=[],
        metavar="NAME",
        help="also treat this request header as a credential, e.g. X-Session-Token (repeatable)",
    )
    scan.add_argument(
        "--credential-query-param",
        action="append",
        default=[],
        metavar="NAME",
        help="also treat this query parameter as a credential (repeatable)",
    )
    config = scan.add_mutually_exclusive_group()
    config.add_argument("--config", type=Path, metavar="FILE", help="config file (default: .shadowapi-guard.yml in the working directory)")
    config.add_argument("--no-config", action="store_true", help="ignore any config file")

    sub.add_parser("rules", help="list the available rules")
    return parser


def _cmd_rules() -> int:
    for r in RULES.values():
        traffic = " (needs --traffic)" if r.needs_traffic else ""
        print(f"{r.id}  {r.name:<26} {r.severity.label():<6} {r.summary}{traffic}")
    return EXIT_OK


def _settings(args: argparse.Namespace) -> Settings:
    """Merge the config file (if any) with the flags: scalars from flags win, lists add up."""
    path = None if args.no_config else (args.config or find_config(Path.cwd()))
    base = load_config(path) if path is not None else Settings()
    return Settings(
        fail_on=Severity.parse(args.fail_on) if args.fail_on else base.fail_on,
        baseline=args.baseline or base.baseline,
        disable=(*base.disable, *args.disable),
        severity={**base.severity, **parse_severity_overrides(args.severity, "--severity")},
        credential_headers=(*base.credential_headers, *args.credential_header),
        credential_query_params=(*base.credential_query_params, *args.credential_query_param),
        ignore_paths=(*base.ignore_paths, *args.ignore_path),
        source=base.source,
    )


def _cmd_scan(args: argparse.Namespace) -> int:
    settings = _settings(args)
    spec = load_spec(args.spec)
    traffic = None
    if args.traffic is not None:
        # Teach the traffic reader the spec's own apiKey names so captures that
        # authenticate with e.g. `X-Partner-Key` are not counted as anonymous.
        schemes = spec.security_schemes.values()
        headers = [s.param_name for s in schemes if s.type == "apiKey" and s.location == "header" and s.param_name]
        query = [s.param_name for s in schemes if s.type == "apiKey" and s.location == "query" and s.param_name]
        traffic = load_traffic(
            args.traffic,
            credential_headers=[*headers, *settings.credential_headers],
            credential_query_params=[*query, *settings.credential_query_params],
        )

    baseline = load_baseline(settings.baseline) if settings.baseline is not None else None
    report = analyze(
        spec,
        traffic,
        str(args.traffic) if args.traffic else None,
        disabled=settings.disable,
        baseline=baseline,
        severity_overrides=settings.severity,
        ignore_paths=settings.ignore_paths,
    )
    rendered = REPORTERS[args.format](report)
    if args.write_baseline is not None:
        _write(args.write_baseline, render_baseline([*report.findings, *report.suppressed]), "baseline")
    if args.output is not None:
        _write(args.output, rendered, "report")
    else:
        try:
            sys.stdout.write(rendered)
            sys.stdout.flush()
        except OSError as exc:
            # e.g. piped into `head`: the reader left, the exit code still matters.
            # Windows reports a closed pipe as EINVAL rather than BrokenPipeError.
            if not isinstance(exc, BrokenPipeError) and exc.errno != errno.EINVAL:
                raise
            sys.stdout = open(os.devnull, "w")  # noqa: SIM115 - avoid a second error at interpreter exit

    if args.write_baseline is not None:
        return EXIT_OK
    return EXIT_FINDINGS if report.failing(settings.fail_on) else EXIT_OK


def _tolerate_unencodable_output() -> None:
    """Escape characters the console cannot encode instead of failing the scan.

    A spec title or path with non-ASCII characters, printed to a legacy Windows
    code page or an ASCII-only pipe, would otherwise raise UnicodeEncodeError.
    Files written with ``-o`` are always UTF-8.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None and (getattr(stream, "encoding", "") or "").lower().replace("-", "") != "utf8":
            reconfigure(errors="backslashreplace")


def _write(path: Path, text: str, what: str) -> None:
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot write {what} to {path}: {exc.strerror or exc}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)  # argparse exits with 2 on usage errors
    _tolerate_unencodable_output()
    try:
        if args.command == "rules":
            return _cmd_rules()
        return _cmd_scan(args)
    except (InputError, ValueError) as exc:
        print(f"shadowapi-guard: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:
        # Never let a crash look like "findings" (exit 1) to a CI pipeline.
        print(f"shadowapi-guard: internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR
