"""Side-effect-free configuration validation shared with diagnostics."""

import json
import os
from typing import Dict, Optional

from clawmark.backends.errors import InvalidSettings


def integer_setting(
    name: str, default: int, *, minimum: int = 1, maximum: Optional[int] = None
) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        raise InvalidSettings(f"{name} must be an integer") from None
    if value < minimum or (maximum is not None and value > maximum):
        interval = (
            f"between {minimum} and {maximum}" if maximum else f"at least {minimum}"
        )
        raise InvalidSettings(f"{name} must be {interval}")
    return value


def analysis_options(name: str) -> Dict:
    try:
        value = json.loads(os.getenv(name, "{}"))
    except ValueError:
        raise InvalidSettings(f"{name} must be a JSON object") from None
    if not isinstance(value, dict) or any(
        not isinstance(key, str) or type(item) not in (bool, int, str)
        for key, item in value.items()
    ):
        raise InvalidSettings(
            f"{name} must contain boolean, integer, or string settings"
        )
    return value
