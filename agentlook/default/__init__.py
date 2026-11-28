from .exceptions import AgentLookException

env_global_name: str = "AGENTLOOK_HOME"

# ── Valkey database mapping ─────────────────────────────────────────────
# Single source of truth for all DB numbers used across the project.
# NOTE: DB_TASKS must be defined before importing AbstractManager to avoid
# circular import issues (abstractmanager.py uses DB_TASKS).
DB_CONFIG = 0    # Meta: last collection, window, loaded signatures
DB_TASKS = 1     # Process running state (running / shutdown) and collection log
DB_HOSTS = 2     # One hash per IP (tools, level, hoster, first/last seen) + indexes
DB_SERVICES = 3  # Co-hosting: every service seen on a tracked IP, per port
DB_CLUSTERS = 4  # Operator / build clusters and their members
DB_STATS = 5     # Per-day sets of seen IPs and the precomputed summary

from .abstractmanager import AbstractManager  # noqa
from .config import get_homedir, load_configs, get_config, get_socket_path  # noqa


__all__ = [
    "AgentLookException",
    "AbstractManager",
    "get_homedir",
    "load_configs",
    "get_config",
    "get_socket_path",
    "DB_CONFIG",
    "DB_TASKS",
    "DB_HOSTS",
    "DB_SERVICES",
    "DB_CLUSTERS",
    "DB_STATS",
]
