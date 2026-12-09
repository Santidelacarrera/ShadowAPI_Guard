from __future__ import annotations

from pathlib import Path

import pytest

from shadowapi_guard.matching import PathMatcher, group_path
from shadowapi_guard.parsers import load_spec


@pytest.fixture
def matcher(spec_file: Path) -> PathMatcher:
    return PathMatcher(load_spec(spec_file))


@pytest.mark.parametrize(
    "path, expected",
    [
        ("/items", "/items"),
        ("/items/", "/items"),
        ("/v1/items/42", "/items/{id}"),
        ("/items/special", "/items/special"),  # literal beats template
        ("/v1/items/special", "/items/special"),
        ("/items/42/children", None),
        ("/v2/items", None),
        ("/v1", None),
    ],
)
def test_match(matcher: PathMatcher, path: str, expected: str | None) -> None:
    assert matcher.match(path) == expected


@pytest.mark.parametrize(
    "path, grouped",
    [
        ("/users/42/export", "/users/{id}/export"),
        ("/users/3fa85f64-5717-4562-b3fc-2c963f66afa6", "/users/{id}"),
        ("/very-long-but-perfectly-normal-segment", "/very-long-but-perfectly-normal-segment"),
        ("/", "/"),
    ],
)
def test_group_path(path: str, grouped: str) -> None:
    assert group_path(path) == grouped
