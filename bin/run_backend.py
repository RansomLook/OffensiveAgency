#!/usr/bin/env python3
"""Gère la base backend (le cache redis/valkey sur socket unix).

    poetry run run-backend --start   # démarre le cache s'il ne tourne pas
    poetry run run-backend --stop    # arrête le cache
    poetry run run-backend           # attend que le cache soit up (statut)
"""

from __future__ import annotations

import argparse
import os
import time
from pathlib import Path
from subprocess import Popen

try:
    from valkey import Valkey
    from valkey.exceptions import ConnectionError as _ConnError
except ImportError:  # pragma: no cover
    from redis import Redis as Valkey  # type: ignore[assignment]
    from redis.exceptions import ConnectionError as _ConnError  # type: ignore[assignment]

from agentlook.default import get_homedir, get_socket_path
from agentlook.default.logging import get_logger

logger = get_logger("run_backend")


def check_running(name: str) -> bool:
    socket_path = get_socket_path(name)
    if not os.path.exists(socket_path):
        return False
    try:
        return bool(Valkey(unix_socket_path=socket_path).ping())
    except _ConnError:
        return False


def launch_cache(storage_directory: Path | None = None) -> None:
    storage_directory = storage_directory or get_homedir()
    if not check_running("cache"):
        Popen(["./run_redis.sh"], cwd=(storage_directory / "cache"))


def shutdown_cache() -> None:
    r = Valkey(unix_socket_path=get_socket_path("cache"))
    r.shutdown(save=True)
    logger.info("Redis cache database shutdown.")


def check_all(stop: bool = False) -> None:
    running = False
    while True:
        try:
            running = check_running("cache")
        except Exception:
            running = False
        if stop and not running:
            break
        if not stop and running:
            break
        logger.info("Waiting on cache to %s", "stop" if stop else "start")
        time.sleep(1)


def main() -> None:
    parser = argparse.ArgumentParser(description="Gère les bases backend.")
    parser.add_argument("--start", action="store_true", default=False, help="Démarre le cache")
    parser.add_argument("--stop", action="store_true", default=False, help="Arrête le cache")
    parser.add_argument("--status", action="store_true", default=True, help="Affiche le statut")
    args = parser.parse_args()

    if args.start:
        launch_cache()
    if args.stop:
        shutdown_cache()
    if not args.stop and args.status:
        check_all()


if __name__ == "__main__":
    main()
