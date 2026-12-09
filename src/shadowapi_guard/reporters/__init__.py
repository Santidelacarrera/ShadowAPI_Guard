"""Output formats. Each reporter turns a :class:`Report` into a string."""

from collections.abc import Callable

from shadowapi_guard.engine import Report
from shadowapi_guard.reporters.console import render_console
from shadowapi_guard.reporters.json_report import render_json
from shadowapi_guard.reporters.markdown import render_markdown
from shadowapi_guard.reporters.sarif import render_sarif

REPORTERS: dict[str, Callable[[Report], str]] = {
    "console": render_console,
    "json": render_json,
    "markdown": render_markdown,
    "sarif": render_sarif,
}

__all__ = ["REPORTERS", "render_console", "render_json", "render_markdown", "render_sarif"]
