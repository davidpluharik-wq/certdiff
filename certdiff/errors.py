"""Errors raised by certdiff for unusable input."""

from __future__ import annotations


class CertdiffError(Exception):
    """Base class for errors reported as ``certdiff: <message>``."""


class InputError(CertdiffError):
    """A file, argument or timestamp could not be read, decoded or used."""
