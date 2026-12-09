"""Summarise a mutmut 3 run as a Markdown table (mutation score per module).

    mutmut run
    python scripts/mutation_summary.py mutants

mutmut stores, per mutated module, the exit code of the test run for each mutant:
0 means the tests still passed (the mutant *survived*), 33/5 mean no test covered
it, ``None`` means it was not run; any other code means the tests caught it.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(root: str = "mutants") -> int:
    rows = []
    for meta in sorted(Path(root, "src").rglob("*.meta")):
        codes = json.loads(meta.read_text())["exit_code_by_key"].values()
        ran = [c for c in codes if c is not None]
        survived = sum(1 for c in ran if c == 0)
        untested = sum(1 for c in ran if c in (5, 33))
        killed = len(ran) - survived - untested
        if ran:
            rows.append((meta.relative_to(Path(root, "src")).as_posix().removesuffix(".meta"), len(ran), killed, survived, untested))
    if not rows:
        print("No mutmut results found.")
        return 1
    print("| module | mutants | killed | survived | not covered | score |")
    print("|---|---:|---:|---:|---:|---:|")
    for name, total, killed, survived, untested in rows:
        print(f"| {name} | {total} | {killed} | {survived} | {untested} | {100 * killed / total:.1f} % |")
    total, killed = sum(r[1] for r in rows), sum(r[2] for r in rows)
    print(f"| **all** | {total} | {killed} | {sum(r[3] for r in rows)} | {sum(r[4] for r in rows)} | **{100 * killed / total:.1f} %** |")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
