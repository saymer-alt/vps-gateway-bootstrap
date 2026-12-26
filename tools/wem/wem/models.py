"""Shared constants, exceptions and small type helpers for WEM MVP-1."""
from typing import Dict, List, Optional

TOOL_NAME = "wem"
TOOL_VERSION = "0.1.0-mvp1"

STATES = ("HEALTHY", "SUSPECT", "DEGRADED", "FAILED", "UNKNOWN")

EXIT_OK = 0
EXIT_INTERNAL = 1
EXIT_USAGE = 2
EXIT_ATTENTION = 3
EXIT_FAILED = 4

# Closed reason/error vocabulary used by the contracts.
REASON_NO_OBSERVATIONS = "NO_OBSERVATIONS"
REASON_NEGATIVE_MEASUREMENT = "NEGATIVE_MEASUREMENT"
REASON_INCOMPLETE_REPORT = "INCOMPLETE_REPORT"
REASON_ADAPTER_ERROR = "ADAPTER_ERROR"
REASON_SHARED_NETWORK_ERROR = "SHARED_NETWORK_ERROR"
REASON_ENDPOINT_FAILURE = "ENDPOINT_FAILURE"
REASON_CONFIG_ERROR = "CONFIG_ERROR"


class WemError(Exception):
    """Base error with a stable machine-readable code and safe message."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message or code


class ConfigError(WemError):
    """Configuration or input validation error (exit code 2)."""


class FixtureError(WemError):
    """Mock Mihomo fixture error (exit code 2)."""


class ScoutError(WemError):
    """Scout adapter input error (recorded; does not crash status)."""


def safe_error_dict(code: str, message: str = "") -> Dict[str, str]:
    return {"code": code, "message": message or code}


def append_unique(items: List[str], value: str) -> None:
    if value not in items:
        items.append(value)


def maybe_str(value: object) -> Optional[str]:
    return value if isinstance(value, str) else None
