#!/usr/bin/env python3
"""Compatibility launcher; the application lives in src/clawmark.

Redirect imports too, so this file cannot shadow the package from a checkout.
New commands can use ``clawmark`` or ``python -m clawmark`` after installation.
"""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys

_spec = spec_from_file_location(
    "clawmark", Path(__file__).resolve().parent / "src/clawmark/__init__.py"
)
_package = module_from_spec(_spec)
sys.modules["clawmark"] = _package
_spec.loader.exec_module(_package)

if __name__ == "__main__":
    from clawmark.cli import main

    sys.exit(main())
