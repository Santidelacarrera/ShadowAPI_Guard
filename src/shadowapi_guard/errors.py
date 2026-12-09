"""Errors that the CLI maps to exit code 2 (bad input), never to a crash."""


class InputError(Exception):
    """A file could not be read or does not have the expected shape."""
