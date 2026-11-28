"""Centralized logging configuration for AgentLook.

Log level is resolved in this order:
  1. Environment variable ``AGENTLOOK_LOG_LEVEL`` (DEBUG, INFO, WARNING, ERROR)
  2. ``loglevel`` key in ``config/generic.json``
  3. Default: INFO

Three log destinations, chosen by the *target* (env ``AGENTLOOK_LOG_TARGET``,
set to ``scripts`` by the worker entrypoints, ``web`` otherwise):

  * target ``web``     -> one file per level (``logs/<level>.log``), for the site.
  * target ``scripts`` -> a single ``logs/scripts.log`` (cron + manual worker runs).
  * always             -> ``logs/audit.log`` (auth + config/admin changes), fed
    only via :func:`audit`, isolated from the app loggers (propagate=False).

All file handlers are :class:`WatchedFileHandler` (multi-process safe: the web's
gunicorn workers and the cron workers may append concurrently). Rotation is left
to the system ``logrotate`` (rename + create; the handler reopens on inode change).

Usage:
    from agentlook.default.logging import get_logger, audit
    logger = get_logger('rf')
    logger.info('Starting fetch cycle')
    audit('config.update', target='days_to_retrieve_auth', actor='fkz')
"""

import logging
import os
from pathlib import Path

from .config import get_config, get_homedir

_INITIALIZED = False
_AUDIT_NAME = "agentlook.audit"

_LEVEL_MAP = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}


def _resolve_level() -> int:
    env = os.environ.get("AGENTLOOK_LOG_LEVEL", "").upper()
    if env in _LEVEL_MAP:
        return _LEVEL_MAP[env]
    try:
        cfg = get_config("generic", "loglevel", quiet=True)
        if cfg and str(cfg).upper() in _LEVEL_MAP:
            return _LEVEL_MAP[str(cfg).upper()]
    except Exception:
        pass
    return logging.INFO


def _resolve_target() -> str:
    """'scripts' pour les workers cron/manuels, 'web' (défaut) pour le site."""
    return "scripts" if os.environ.get("AGENTLOOK_LOG_TARGET", "").lower() == "scripts" else "web"


def _ensure_log_dir() -> Path:
    log_dir = get_homedir() / "logs"
    log_dir.mkdir(exist_ok=True)
    return log_dir


class _LevelFilter(logging.Filter):
    """Only accept records at exactly the given level."""

    def __init__(self, level: int) -> None:
        super().__init__()
        self._level = level

    def filter(self, record: logging.LogRecord) -> bool:
        return record.levelno == self._level


def _watched(path: Path) -> "logging.Handler":
    """WatchedFileHandler = sûr en multi-process + rouvre après logrotate."""
    from logging.handlers import WatchedFileHandler
    return WatchedFileHandler(str(path), encoding="utf-8")


def setup_logging(level: int | None = None) -> None:
    """Initialise le logging : console + fichiers selon la cible + audit isolé."""
    global _INITIALIZED
    if _INITIALIZED:
        return
    _INITIALIZED = True

    if level is None:
        level = _resolve_level()

    log_dir = _ensure_log_dir()
    formatter = logging.Formatter("%(asctime)s %(name)-20s %(levelname)-8s %(message)s",
                                  datefmt="%Y-%m-%d %H:%M:%S")

    root = logging.getLogger()
    root.setLevel(level)

    if not root.handlers:
        if _resolve_target() == "scripts":
            # cron + runs manuels des workers -> un seul fichier, tous niveaux
            h = _watched(log_dir / "scripts.log")
            h.setFormatter(formatter)
            h.setLevel(level)
            root.addHandler(h)
        else:
            # site web -> un fichier par niveau (le viewer /admin/logs filtre dessus)
            for lvl_name, lvl_value in _LEVEL_MAP.items():
                if lvl_value < level:
                    continue
                h = _watched(log_dir / f"{lvl_name.lower()}.log")
                h.setFormatter(formatter)
                h.setLevel(lvl_value)
                h.addFilter(_LevelFilter(lvl_value))
                root.addHandler(h)

        console = logging.StreamHandler()  # -> stdout/journald sous systemd
        console.setFormatter(formatter)
        console.setLevel(level)
        root.addHandler(console)

    # ── audit : logger dédié, isolé des loggers applicatifs ──────────────
    audit_logger = logging.getLogger(_AUDIT_NAME)
    if not audit_logger.handlers:
        audit_logger.setLevel(logging.INFO)
        audit_logger.propagate = False  # ne pollue pas les logs app/scripts
        ah = _watched(log_dir / "audit.log")
        ah.setFormatter(logging.Formatter("%(asctime)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
        audit_logger.addHandler(ah)


def get_logger(name: str) -> logging.Logger:
    """Return a named logger, initializing the logging system if needed."""
    setup_logging()
    return logging.getLogger(f"agentlook.{name}")


def audit(action: str, target: str = "", actor: str = "-", ok: bool = True) -> None:
    """Écrit une entrée d'audit (``logs/audit.log``) : auth + modifs config/admin.

    Format : ``<ts> <actor> <OK|FAIL> <action> <target>``. Volontairement séparé
    des logs applicatifs (traçabilité réglementaire, rétention propre).
    """
    setup_logging()
    logging.getLogger(_AUDIT_NAME).info(
        "%-12s %-4s %-24s %s", actor, "OK" if ok else "FAIL", action, target)
