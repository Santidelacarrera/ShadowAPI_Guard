# 10. Stream NDJSON captures

Date: 2026-12-09 · Status: Accepted

## Context

At v0.1.0 every capture was read into one string and parsed whole. Peak memory was about 11 times the file size (441 MB for a 40 MB capture in `scripts/bench_cli.py`), so captures were capped at 50 MB. NDJSON is the format proxies and log pipelines emit for long captures, and it does not need to be held whole: each line is one request.

## Decision

- When the first non-blank line of a capture is, on its own, a JSON object with a `method` key, the file is read line by line and each line becomes an `Observation` immediately. Only one line is held at a time; each line is limited to 1 MiB, and the file size is not limited.
- Every other capture (a JSON array, a HAR file, a `{"requests": [...]}` wrapper, or any pretty-printed document, whose first line is `[` or `{`) keeps the whole-document path and the 50 MB limit.
- `Observation` uses `__slots__` to cut the per-request cost of what is kept.
- A property-based test asserts that for any list of request-shaped records, streaming the NDJSON form gives the same observations, or the same error type, as parsing the JSON array form.

## Consequences

- Measured with `scripts/bench_cli.py`: peak Python heap for 400,000 requests fell from 441 MB to 93 MB, and a 99 MB capture with 1,000,000 requests is analysed in 9.4 s with a 236 MB peak.
- With NDJSON, an error on a later line is reported after earlier lines were parsed, so the first error in file order wins (previously a JSON syntax error anywhere was reported before a missing field earlier in the file).
- Observations are still all kept in memory, because several rules need every request; streaming the rules themselves would be the next step if captures grow by another order of magnitude.
