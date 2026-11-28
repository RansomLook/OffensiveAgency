#!/usr/bin/env python3
"""Démarre AgentLook : le cache backend puis le site web.

    poetry run start
"""

from __future__ import annotations

from subprocess import Popen, run

from agentlook.default import get_homedir
from agentlook.default.logging import get_logger

logger = get_logger("start")


def main() -> None:
    get_homedir()  # échoue tôt si AGENTLOOK_HOME n'est pas défini
    logger.info("Démarrage du backend (redis)...")
    p = run(["run-backend", "--start"])
    p.check_returncode()
    logger.info("ok.")
    logger.info("Démarrage du site web...")
    Popen(["start_website"])
    logger.info("ok.")


if __name__ == "__main__":
    main()
