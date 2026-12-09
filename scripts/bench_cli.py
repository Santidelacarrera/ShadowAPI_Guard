"""Benchmark of the shadowapi-guard CLI pipeline on synthetic inputs.

Generates an OpenAPI spec and a traffic capture of the requested sizes, then times
each phase (parse spec, parse traffic, run rules, render SARIF) in-process and
reports the median of several repetitions plus the peak Python heap of one run.

    python scripts/bench_cli.py                      # default size matrix
    python scripts/bench_cli.py --ops 500 --requests 1000000 --repeat 3

Numbers depend on the machine: always publish them together with the environment
line this script prints. Inputs are deterministic (fixed seed), so runs compare.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import statistics
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from typing import Any

from shadowapi_guard import __version__
from shadowapi_guard.engine import analyze
from shadowapi_guard.parsers import load_spec, load_traffic
from shadowapi_guard.reporters import render_sarif

METHODS = ["get", "post", "put", "delete"]


def make_inputs(directory: Path, n_ops: int, n_requests: int, seed: int = 7) -> tuple[Path, Path]:
    rng = random.Random(seed)  # noqa: S311  # nosec B311 - synthetic benchmark data, not security
    resources = [f"res{i}" for i in range(max(1, n_ops // 4))]
    paths: dict[str, dict[str, Any]] = {}
    for i in range(n_ops):
        res = resources[i % len(resources)]
        path = f"/{res}" if i % 2 == 0 else f"/{res}/{{id}}"
        paths.setdefault(path, {})[METHODS[(i // 2) % len(METHODS)]] = {"responses": {"200": {"description": "ok"}}}
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Bench API", "version": "1"},
        "servers": [{"url": "https://api.example.com/v1"}],
        "security": [{"bearer": []}],
        "paths": paths,
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    }
    documented = [(m.upper(), p) for p, item in paths.items() for m in item]
    spec_path = directory / "openapi.json"
    spec_path.write_text(json.dumps(spec))

    traffic_path = directory / "traffic.ndjson"
    with traffic_path.open("w") as fh:
        for _ in range(n_requests):
            roll = rng.random()
            if roll < 0.9:  # 90 % documented calls, with concrete ids
                method, path = rng.choice(documented)
                path = path.replace("{id}", str(rng.randint(1, 10_000)))
            elif roll < 0.97:  # shadow endpoints
                method, path = "GET", f"/internal/{rng.choice(['debug', 'admin', 'metrics'])}/{rng.randint(1, 50)}"
            else:  # credentials in the query string
                method, path = "GET", f"/{rng.choice(resources)}?api_key=x"
            headers = {"Authorization": "Bearer x"} if rng.random() < 0.95 else {}
            fh.write(json.dumps({"method": method, "path": f"/v1{path}", "status": 200, "headers": headers}) + "\n")
    return spec_path, traffic_path


def _timed(fn: Callable[[], Any]) -> tuple[float, Any]:
    start = time.perf_counter()
    result = fn()
    return time.perf_counter() - start, result


def bench(n_ops: int, n_requests: int, repeat: int) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as d:
        spec_path, traffic_path = make_inputs(Path(d), n_ops, n_requests)
        phases: dict[str, list[float]] = {"spec": [], "traffic": [], "rules": [], "sarif": [], "total": []}
        findings = 0
        for _ in range(repeat):
            t_spec, spec = _timed(lambda: load_spec(spec_path))
            t_traffic, traffic = _timed(lambda: load_traffic(traffic_path))
            t_rules, report = _timed(lambda: analyze(spec, traffic, str(traffic_path)))  # noqa: B023 - evaluated immediately
            t_sarif, _ = _timed(lambda: render_sarif(report))  # noqa: B023 - evaluated immediately
            findings = len(report.findings)
            for k, v in zip(phases, (t_spec, t_traffic, t_rules, t_sarif, t_spec + t_traffic + t_rules + t_sarif), strict=True):
                phases[k].append(v)

        tracemalloc.start()
        render_sarif(analyze(load_spec(spec_path), load_traffic(traffic_path)))
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        size = traffic_path.stat().st_size
    med = {k: statistics.median(v) for k, v in phases.items()}
    return {
        "ops": n_ops,
        "requests": n_requests,
        "traffic_mb": size / 1e6,
        "findings": findings,
        **{f"{k}_s": v for k, v in med.items()},
        "req_per_s": n_requests / med["total"],
        "peak_heap_mb": peak / 1e6,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ops", type=int, nargs="*", default=[50, 500])
    ap.add_argument("--requests", type=int, nargs="*", default=[10_000, 100_000])
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--json", action="store_true", help="print raw JSON rows instead of a Markdown table")
    args = ap.parse_args()

    rows = [bench(o, r, args.repeat) for o in args.ops for r in args.requests]
    cpu = f"{platform.machine()}, {os.cpu_count()} logical CPUs"
    env = f"shadowapi-guard {__version__}, Python {platform.python_version()}, {platform.system()} {platform.release()}, {cpu}"
    if args.json:
        print(json.dumps({"environment": env, "rows": rows}, indent=2))
        return 0
    print(f"Environment: {env}; median of {args.repeat} runs\n")
    header = ["operations", "requests", "capture size", "findings", "parse spec", "parse traffic", "rules", "SARIF", "total", "requests/s"]
    print("| " + " | ".join([*header, "peak heap"]) + " |")
    print("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        print(
            f"| {r['ops']:,} | {r['requests']:,} | {r['traffic_mb']:.1f} MB | {r['findings']} | {r['spec_s'] * 1000:.1f} ms "
            f"| {r['traffic_s'] * 1000:.0f} ms | {r['rules_s'] * 1000:.0f} ms | {r['sarif_s'] * 1000:.1f} ms "
            f"| {r['total_s'] * 1000:.0f} ms | {r['req_per_s']:,.0f} | {r['peak_heap_mb']:.0f} MB |"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
