#!/usr/bin/env python3
"""gui.py -- local operator GUI launcher.

An example::

    python3 gui.py --target 10.0.0.5                 # operator mode
    C2_TOKEN=... python3 gui.py --target 10.0.0.5 --readonly
    python3 gui.py --help

The GUI is a client of the control server: it opens no listener of its own and
every action flows through the same authenticated, scope-checked API as the
CLI, so it cannot do anything the scope file would refuse. ``--readonly`` turns
it into a pure view for a shared or wall display.

The implementation lives in :mod:`i2cncit.gui`.
"""

from i2cncit.gui import main

if __name__ == "__main__":
    raise SystemExit(main())
