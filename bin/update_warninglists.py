#!/usr/bin/env python3
"""Fetch or refresh the MISP warning lists, then tag the stored hosts and host names.

    poetry run update-warninglists              # git clone on the first run, git pull afterwards, then tag
    poetry run update-warninglists --no-pull    # tag again with the copy on disk (after changing warninglists_exclude)

The lists live in ``warninglists_dir`` (config/generic.json, ``data/misp-warninglists`` by default), never in
this repository. Each collection also tags with the copy on disk, so in cron run this before ``collect``.
Run by hand, the website shows the new tags within a minute, without a restart.
"""
from __future__ import annotations

import argparse

from agentlook import warninglists
from agentlook.default.logging import get_logger

logger = get_logger("update_warninglists")


def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch the MISP warning lists and tag the tracked IPs and host names.")
    parser.add_argument("--no-pull", action="store_true", help="Do not contact GitHub: tag with the copy already on disk")
    args = parser.parse_args()
    cfg = warninglists.settings()
    failed = False
    if not args.no_pull:
        try:
            logger.info("MISP warning lists in %s at %s", cfg["dir"], warninglists.update(cfg))
        except warninglists.WarninglistError as e:
            failed = True
            logger.error("MISP warning lists not updated: %s", e)
    warninglists.apply()
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
