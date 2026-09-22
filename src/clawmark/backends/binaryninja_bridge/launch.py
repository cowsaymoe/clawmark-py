"""Run the dependency-free bridge on the GUI host without installing ClawMark."""

import importlib
import importlib.util
from pathlib import Path
import sys


def main() -> None:
    name = "clawmark_binaryninja_runtime"
    root = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location(
        name, root / "__init__.py", submodule_search_locations=[str(root)]
    )
    package = importlib.util.module_from_spec(spec)
    sys.modules[name] = package
    spec.loader.exec_module(package)
    command = sys.argv.pop(1)
    if command not in ("relay", "setup"):
        raise ValueError("Expected relay or setup")
    importlib.import_module(f"{name}.{command}").main()


if __name__ == "__main__":
    main()
