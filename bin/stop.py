#!/usr/bin/env python3
"""Arrête AgentLook : les managers (site web) puis le cache backend.

    poetry run stop
"""

from __future__ import annotations

from subprocess import Popen, run

try:
    from valkey import Valkey
    from valkey.exceptions import ConnectionError as _ConnError
except ImportError:  # pragma: no cover
    from redis import Redis as Valkey  # type: ignore[assignment]
    from redis.exceptions import ConnectionError as _ConnError  # type: ignore[assignment]

from agentlook.default import DB_TASKS, get_homedir, get_socket_path
from agentlook.default.logging import get_logger

logger = get_logger("stop")


def main() -> None:
    get_homedir()
    p = Popen(["shutdown"])
    p.wait()
    try:
        r = Valkey(unix_socket_path=get_socket_path("cache"), db=DB_TASKS)
        r.delete("shutdown")
        logger.info("Arrêt des bases...")
        run(["run-backend", "--stop"]).check_returncode()
        logger.info("ok.")
    except _ConnError:
        pass  # déjà arrêté


if __name__ == "__main__":
    main()
