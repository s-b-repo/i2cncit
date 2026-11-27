#!/usr/bin/env python3
"""pcnc.py -- control server entry point.

Kept as a thin launcher so the historical command ``python3 pcnc.py`` keeps
working. The implementation lives in the :mod:`i2cncit` package:

* ``i2cncit.config``      settings, validated from the environment
* ``i2cncit.storage``     cached roster and command stores, atomic writes
* ``i2cncit.scope``       engagement scope enforcement
* ``i2cncit.audit``       append-only operator audit log
* ``i2cncit.botcomms``    authenticated, retrying bot calls
* ``i2cncit.i2p``         I2P router console integration
* ``i2cncit.app``         Flask application factory and start-up

Run ``python3 -m i2cncit`` for the same thing. See ``README.md`` for
configuration and ``SECURITY.md`` for the threat model.
"""

from i2cncit.app import run

if __name__ == "__main__":
    run()
