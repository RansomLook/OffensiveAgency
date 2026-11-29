"""Other sources of hosts, next to ONYPHE: search engines queried through their API.

100 % passive, like the rest: only a search engine is queried, never a tracked host.

Each source is one module in ``agentlook/externals/`` with its queries in a YAML file of the
same name. None is published with the project: copy ``sample.py.sample`` and
``sample.yaml.sample`` to add yours, as many as you want. A module gives::

    NAME = "myengine"                       # optional, the file name by default
    def search(query, day, cfg): ...        # yields one dict per host seen that day
    def quota_left(cfg): ...                # optional: rows left, or None when unknown

``search`` yields rows with these keys, all optional but ``ip``: ip, port, tls (bool), hostname,
title, country, asn, organization, cert_subject_cn, cert_issuer_cn. It raises
:class:`ExternalError` when the engine refuses a call.

The settings of a source sit in config/generic.json, which is never published::

    "externals": {"myengine": {"key": "...", "endpoint": "https://...", "min_quota": 10000}}

A source with no ``key`` is disabled. Whatever else the block holds is handed to the module.

A quota of returned rows is the usual limit, so the collection is incremental: each run
fetches, for each query, the complete days that no earlier run fetched (seven days back at
most), one query per source, tool, family and day. The day of the query is the observation day.

Rows are written as ONYPHE-shaped documents, so that ``agentlook.ingest`` reads every source
the same way::

    <raw>/external/<day>/<tool>/<family>@<source>.ndjson

On the site and in the API all of them appear as "external source": a clue counts once per
family, whichever engine saw it.
"""
from __future__ import annotations

import importlib
import json
from datetime import date, timedelta
from functools import lru_cache
from pathlib import Path
from types import ModuleType
from typing import Any

import yaml

from .default import get_config
from .default.logging import get_logger

logger = get_logger("external")

BACKFILL_DAYS = 7    # first run, or after a gap: how far back to go
_DIR = Path(__file__).resolve().parent / "externals"


class ExternalError(RuntimeError):
    """An external source refused a call or is not usable. Never fatal for a collection."""


@lru_cache(maxsize=None)
def sources() -> dict[str, ModuleType]:
    """{name: module} for every module of ``agentlook/externals`` that has a query file."""
    out: dict[str, ModuleType] = {}
    for path in sorted(_DIR.glob("*.py")):
        if path.stem.startswith("_") or not path.with_suffix(".yaml").exists():
            continue
        try:
            module = importlib.import_module(f"agentlook.externals.{path.stem}")
        except Exception as e:  # a broken module must not stop the others
            logger.warning("external source %s not loaded: %s", path.stem, type(e).__name__)
            continue
        if callable(getattr(module, "search", None)):
            out[str(getattr(module, "NAME", path.stem))] = module
    return out


def _suffix(name: str) -> str:
    """Files are ``<family>@<source>.ndjson``; a module may set SUFFIX = "" to keep older bare names."""
    return str(getattr(sources()[name], "SUFFIX", f"@{name}"))


@lru_cache(maxsize=None)
def load_queries() -> dict[str, list[dict[str, Any]]]:
    """{tool: [spec]} over every source. A spec has family, query, source, file and maybe title_re."""
    out: dict[str, list[dict[str, Any]]] = {}
    for name, module in sources().items():
        path = Path(str(module.__file__)).with_suffix(".yaml")
        with path.open(encoding="utf-8") as f:
            tools = (yaml.safe_load(f) or {}).get("tools") or {}
        for slug, specs in tools.items():
            seen: dict[str, int] = {}
            for spec in specs:
                # a tool may have several queries of one family: each needs its own file, or the
                # second would read as already done and its title_re would apply to the first's rows
                n = seen[spec["family"]] = seen.get(spec["family"], 0) + 1
                stem = spec["family"] if n == 1 else f'{spec["family"]}-{n}'
                out.setdefault(slug, []).append({**spec, "source": name, "file": f"{stem}{_suffix(name)}"})
    return out


def _settings(name: str) -> dict[str, Any]:
    """Settings of one source, or {} when it is not configured."""
    try:
        cfg = dict((get_config("generic", "externals", quiet=True) or {}).get(name) or {})
    except KeyError:
        cfg = {}
    if not cfg and getattr(sources()[name], "LEGACY_KEYS", False):  # settings written before sources had names
        try:
            cfg = {"key": get_config("generic", "external_key", quiet=True), "endpoint": get_config("generic", "external_endpoint", quiet=True),
                   "min_quota": get_config("generic", "external_min_quota", quiet=True)}
        except KeyError:
            cfg = {}
    return cfg if str(cfg.get("key") or "").strip() else {}


def doc(row: dict[str, Any], day: str) -> dict[str, Any]:
    """One row of a source as an ONYPHE-shaped document."""
    ip, asn, port = str(row["ip"]), str(row.get("asn") or ""), row.get("port")
    d: dict[str, Any] = {"@category": "external", "@timestamp": f"{day}T00:00:00.000Z",
                         "ip": {"dest": ip, "asn": (asn if asn.upper().startswith("AS") else f"AS{asn}") if asn else None,
                                "organization": row.get("organization") or None, "country": row.get("country") or None},
                         "tcp": {"dest": int(port) if str(port).isdigit() else None},
                         "app": {"tls": "true" if row.get("tls") else "false"}}
    if row.get("title"):
        d["html"] = {"title": {"raw": str(row["title"])}}
    if row.get("cert_subject_cn") or row.get("cert_issuer_cn"):
        d["cert"] = {"subject": {"cn": str(row.get("cert_subject_cn") or "")}, "issuer": {"cn": str(row.get("cert_issuer_cn") or "")}}
    name = str(row.get("hostname") or "").split("://")[-1].split("/")[0].rsplit(":", 1)[0]
    if name and name != ip:
        d["http"] = {"hostname": name}
    return d


def _missing(raw: Path, today: date, specs: list[tuple[str, dict[str, Any]]]) -> dict[str, list[tuple[str, dict[str, Any]]]]:
    """{day: [(tool, spec)]} still to fetch: complete days, yesterday at the latest.

    A query is done for a day once its file exists in any raw directory, even empty. A tool
    added to a query file later is therefore fetched for the days the others already have.
    """
    done = {(p.parent.parent.name, p.parent.name, p.stem) for p in raw.parent.glob("*/external/*/*/*.ndjson")}
    out: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for n in range(BACKFILL_DAYS, 0, -1):
        day = (today - timedelta(days=n)).isoformat()
        todo = [(slug, spec) for slug, spec in specs if (day, slug, spec["file"]) not in done]
        if todo:
            out[day] = todo
    return out


def _fetch_source(name: str, cfg: dict[str, Any], raw: Path, today: date) -> int:
    module = sources()[name]
    specs = [(slug, spec) for slug, tool in load_queries().items() for spec in tool if spec["source"] == name]
    missing = _missing(raw, today, specs)
    if not missing:
        logger.info("external source %s: nothing to fetch", name)
        return 0
    floor = int(cfg.get("min_quota") or 0)
    total = 0
    for day, todo in missing.items():
        left = module.quota_left(cfg) if callable(getattr(module, "quota_left", None)) else None
        if left is not None and left < floor:
            logger.warning("external source %s: %s rows left, under the floor of %s: stopped before %s", name, left, floor, day)
            break
        rows_day = 0
        for slug, spec in todo:
            out = raw / "external" / day / slug / f'{spec["file"]}.ndjson'
            out.parent.mkdir(parents=True, exist_ok=True)
            part = out.with_suffix(".part")
            got = 0
            with part.open("w", encoding="utf-8") as f:
                for row in module.search(spec["query"], day, cfg):
                    if row.get("ip"):
                        f.write(json.dumps(doc(row, day), ensure_ascii=False) + "\n")
                        got += 1
            part.rename(out)  # a file that exists is a finished query
            rows_day += got
        logger.info("external source %s, %s: %s queries, %s rows", name, day, len(todo), rows_day)
        total += rows_day
    return total


def fetch(raw: Path, today: date | None = None) -> int:
    """Fetch the missing days of every configured source into ``raw``. Returns the number of rows."""
    total = 0
    for name in sources():
        cfg = _settings(name)
        if not cfg:
            continue
        try:
            total += _fetch_source(name, cfg, raw, today or date.today())
        except ExternalError as e:  # one source down does not stop the others
            logger.warning("external source %s skipped: %s", name, e)
    return total
