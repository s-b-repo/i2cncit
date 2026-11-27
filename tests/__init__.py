"""Test package.

Keeps the framework's own log output out of the test report unless a test is
explicitly checking logging behaviour.
"""

from __future__ import annotations

import logging

logging.getLogger("i2cncit").setLevel(logging.CRITICAL)
logging.getLogger("werkzeug").setLevel(logging.CRITICAL)
