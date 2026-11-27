#!/usr/bin/env python3
"""cli.py -- operator CLI entry point.

Kept as a thin launcher so the historical command ``python3 cli.py`` keeps
working. The implementation lives in :mod:`i2cncit.cli`, which exposes a
scriptable subcommand interface::

    python3 cli.py status
    python3 cli.py bots
    python3 cli.py send <botid> "<command>"
    python3 cli.py runall "<command>"
    python3 cli.py push "<command>"
    python3 cli.py clear <botid>
    python3 cli.py scope
    python3 cli.py audit --limit 50

Run ``python3 -m i2cncit.cli --help`` for the same thing.
"""

from i2cncit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
