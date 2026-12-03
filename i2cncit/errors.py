"""Exception hierarchy.

Every failure mode the framework raises derives from :class:`I2cncitError` so
callers can catch one type. ``ValidationError`` and ``ScopeViolation`` exist so
HTTP handlers can map them to 400 and 403 respectively.
"""

from __future__ import annotations


class I2cncitError(Exception):
    """Base class for every error raised by this package."""


class ConfigError(I2cncitError):
    """A configured value is missing or out of range."""


class ValidationError(I2cncitError, ValueError):
    """Operator- or peer-supplied data failed validation (HTTP 400)."""


class ScopeViolation(I2cncitError):
    """A target is outside the authorised engagement scope (HTTP 403)."""


class I2PError(I2cncitError):
    """The I2P router could not be reached or refused a request."""


__all__ = [
    "ConfigError",
    "I2PError",
    "I2cncitError",
    "ScopeViolation",
    "ValidationError",
]
