"""i2cncit -- a C2 / red-team control server with I2P roster sharing.

The package is split so each concern can be tested in isolation:

``config``      settings loaded and validated from the environment
``errors``      exception hierarchy
``validation``  input validation and outbound-URL construction
``storage``     atomic file writes, cached roster and command stores
``auth``        bearer-token authentication
``ratelimit``   bounded rolling-window rate limiting
``scope``       engagement scope enforcement
``audit``       append-only operator audit log
``botcomms``    authenticated, retrying outbound bot calls
``i2p``         I2P router console integration
``app``         Flask application factory and start-up

Run ``python3 pcnc.py`` or ``python3 -m i2cncit``.
"""

from __future__ import annotations

__version__ = "0.2.0"

__all__ = ["__version__"]
