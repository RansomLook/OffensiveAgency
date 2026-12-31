#!/usr/bin/env python3
"""Lance le site web sous gunicorn, supervisé par AbstractManager.

Démarré par ``poetry run start``. Sert ``website/web:app`` sur
website_listen_ip:website_listen_port (config/generic.json).
"""

from __future__ import annotations

import logging
from subprocess import Popen

from agentlook.default import AbstractManager, get_config, get_homedir

logging.basicConfig(format="%(asctime)s %(name)s %(levelname)s:%(message)s", level=logging.INFO)


class Website(AbstractManager):
    def __init__(self, loglevel: int = logging.INFO) -> None:
        super().__init__(loglevel)
        self.script_name = "website"
        self.process = self._launch_website()
        self.set_running()

    def _launch_website(self) -> Popen:  # type: ignore[type-arg]
        website_dir = get_homedir() / "website"
        ip = get_config("generic", "website_listen_ip")
        port = get_config("generic", "website_listen_port")
        return Popen(
            [
                "gunicorn",
                # Each worker keeps its own copy of the host records (see website/web/__init__.py): two workers with
                # four threads serve as many requests at once as four workers, with half the memory. A worker is
                # replaced after about 2000 requests, which gives back the memory that Python keeps after a rebuild.
                "-w", "2",
                "--threads", "4",
                "--max-requests", "2000",
                "--max-requests-jitter", "200",
                "--graceful-timeout", "2",
                "--timeout", "300",
                "-b", f"{ip}:{port}",
                "web:app",
            ],
            cwd=website_dir,
        )


def main() -> None:
    w = Website()
    w.run(sleep_in_sec=10)


if __name__ == "__main__":
    main()
