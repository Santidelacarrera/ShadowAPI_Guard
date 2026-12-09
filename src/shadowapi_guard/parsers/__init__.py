"""Readers that turn user files into :mod:`shadowapi_guard.models` objects."""

from shadowapi_guard.parsers.openapi import load_spec
from shadowapi_guard.parsers.traffic import load_traffic

__all__ = ["load_spec", "load_traffic"]
