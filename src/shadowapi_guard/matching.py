"""Match concrete request paths against OpenAPI path templates."""

from __future__ import annotations

import heapq
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from shadowapi_guard.models import ApiSpec, Operation

_PARAM = re.compile(r"\{[^}/]+\}")

# Segments that look like identifiers. Used only to group undocumented paths
# in reports (`/v2/users/41` and `/v2/users/42` become one shadow endpoint).
_ID_SEGMENT = re.compile(
    r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,}|(?=[^/]*\d)[A-Za-z0-9_-]{24,})$"
)


def _norm(path: str) -> str:
    # `/users/` and `/users` are routed the same by most frameworks.
    return path.rstrip("/") or "/"


@dataclass(frozen=True)
class _Template:
    path: str
    regex: re.Pattern[str]
    literal_segments: int


class PathMatcher:
    """Resolve an observed path to the documented template it belongs to.

    Server base paths (``https://api.example.com/v1`` -> ``/v1``) are
    accepted as optional prefixes because captures may be taken in front of
    or behind a gateway that strips them.
    """

    def __init__(self, spec: ApiSpec) -> None:
        self._by_path: dict[str, dict[str, Operation]] = {}
        for op in spec.operations:
            self._by_path.setdefault(op.path, {})[op.method] = op
        for opaque in spec.opaque_paths:
            self._by_path.setdefault(opaque, {})
        templates = [self._compile(p) for p in self._by_path]
        # Captures repeat the same paths many times; cache to keep large runs linear.
        self._cache: dict[str, str | None] = {}
        # Prefer the most specific template: `/users/me` beats `/users/{id}`.
        self._templates = sorted(templates, key=lambda t: (-t.literal_segments, t.path))
        # A template only matches paths with the same number of segments (a parameter never
        # spans a `/`), and a literal first segment must be equal. Index on both so a path is
        # compared with a handful of templates instead of all of them; ranks keep the order above.
        self._index: dict[tuple[int, str | None], list[tuple[int, _Template]]] = {}
        for rank, t in enumerate(self._templates):
            segs = _segments(_norm(t.path))
            first = None if _PARAM.search(segs[0]) else segs[0]
            self._index.setdefault((len(segs), first), []).append((rank, t))
        prefixes = {_norm(_url_path(s)) for s in spec.servers}
        self._prefixes = sorted((p for p in prefixes if p != "/"), key=len, reverse=True)

    @staticmethod
    def _compile(path: str) -> _Template:
        norm = _norm(path)
        pieces = _PARAM.split(norm)
        pattern = "[^/]+".join(re.escape(piece) for piece in pieces)
        literal = sum(1 for seg in norm.split("/") if seg and not _PARAM.search(seg))
        return _Template(path=path, regex=re.compile(f"^{pattern}$"), literal_segments=literal)

    def strip_prefix(self, path: str) -> str:
        """Remove the first matching server base path, so reports use spec-relative paths."""
        norm = _norm(path)
        for prefix in self._prefixes:
            if norm == prefix or norm.startswith(prefix + "/"):
                return _norm(norm[len(prefix) :])
        return norm

    def match(self, path: str) -> str | None:
        """Return the documented template for ``path``, or ``None``."""
        if path not in self._cache:
            self._cache[path] = self._match(path)
        return self._cache[path]

    def _match(self, path: str) -> str | None:
        candidates = [_norm(path)]
        stripped = self.strip_prefix(path)
        if stripped != candidates[0]:
            candidates.append(stripped)
        for cand in candidates:
            for t in self._candidates(cand):
                if t.regex.match(cand):
                    return t.path
        return None

    def _candidates(self, path: str) -> list[_Template]:
        segs = _segments(path)
        literal = self._index.get((len(segs), segs[0]), [])
        wildcard = self._index.get((len(segs), None), [])
        if not wildcard or not literal:
            return [t for _, t in literal or wildcard]
        return [t for _, t in heapq.merge(literal, wildcard, key=lambda rt: rt[0])]

    def operations(self, template: str) -> dict[str, Operation]:
        return self._by_path.get(template, {})


def _segments(norm: str) -> list[str]:
    """Segments of a normalised path: `/` -> [""], `/a/b` -> ["a", "b"]."""
    return norm.split("/")[1:]


def _url_path(url: str) -> str:
    try:
        return urlsplit(url).path
    except ValueError:  # malformed server URL: no base path to strip
        return ""


def group_path(path: str) -> str:
    """Collapse identifier-like segments so related shadow requests are reported once."""
    segments = _norm(path).split("/")
    return "/".join("{id}" if _ID_SEGMENT.match(s) else s for s in segments) or "/"
