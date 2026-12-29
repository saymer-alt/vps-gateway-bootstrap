#!/usr/bin/env python3
"""Launcher for the WEM privileged config broker (root service, -I isolated mode)."""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_WEM_ROOT = os.path.dirname(_HERE)
if _WEM_ROOT not in sys.path:
    sys.path.insert(0, _WEM_ROOT)

from wem.config_broker import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
