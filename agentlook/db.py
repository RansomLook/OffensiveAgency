"""Central Valkey connection helpers.

One connection factory per logical database. Every connection goes through the
unix socket declared in ``cache/cache.conf`` (``get_socket_path('cache')``).
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any

from valkey import Valkey

from .default import DB_CLUSTERS, DB_CONFIG, DB_HOSTS, DB_SERVICES, DB_STATS, DB_TASKS
from .default.config import get_socket_path

# Readable names -> DB numbers, so callers write client("hosts") and not a magic integer.
DB_BY_NAME: dict[str, int] = {
    "config": DB_CONFIG,
    "tasks": DB_TASKS,
    "hosts": DB_HOSTS,
    "services": DB_SERVICES,
    "clusters": DB_CLUSTERS,
    "stats": DB_STATS,
}


@lru_cache(maxsize=None)
def client(name: str) -> Any:
    """Return a cached Valkey client for the named logical database."""
    if name not in DB_BY_NAME:
        raise KeyError(f"Unknown database {name!r}. Known: {sorted(DB_BY_NAME)}")
    return Valkey(unix_socket_path=get_socket_path("cache"), db=DB_BY_NAME[name], decode_responses=True)


def ping() -> bool:
    """True when the Valkey socket answers."""
    try:
        return bool(client("config").ping())
    except Exception:
        return False
