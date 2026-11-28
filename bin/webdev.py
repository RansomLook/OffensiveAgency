#!/usr/bin/env python3
"""Serveur de développement Flask (rechargement auto, debug).

    poetry run webdev

Pour la production, utiliser ``poetry run start`` (gunicorn via start_website).
"""

from __future__ import annotations

from agentlook.default.config import get_config
from website.web import app


def main() -> None:
    ip = get_config("generic", "website_listen_ip", quiet=True) or "127.0.0.1"
    port = get_config("generic", "website_listen_port", quiet=True) or 8000
    app.run(host=ip, port=int(port), debug=True)


if __name__ == "__main__":
    main()
