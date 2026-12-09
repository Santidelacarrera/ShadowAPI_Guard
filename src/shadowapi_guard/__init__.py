"""ShadowAPI Guard: static detection of shadow APIs and unauthenticated endpoints.

The package compares an OpenAPI contract with a capture of observed HTTP
requests. It never sends traffic: every check runs offline on files you give it.
"""

__version__ = "0.2.0"

__all__ = ["__version__"]
