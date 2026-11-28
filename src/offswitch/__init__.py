"""offswitch: a tiny, dependency-free, human-controlled AI off switch."""

from .core import (
    DEFAULT_AUDIT_LOG,
    DEFAULT_ENV_VAR,
    DEFAULT_KILL_FILE,
    KilledError,
    OffSwitch,
    Status,
)

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_AUDIT_LOG",
    "DEFAULT_ENV_VAR",
    "DEFAULT_KILL_FILE",
    "KilledError",
    "OffSwitch",
    "Status",
    "__version__",
]
