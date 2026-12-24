"""Tag the tracked IPs and host names that appear in the MISP warning lists.

The lists come from https://github.com/MISP/misp-warninglists (CC0). They are not shipped with the
tracker: ``poetry run update-warninglists`` clones or pulls them into ``warninglists_dir``
(config/generic.json, ``data/misp-warninglists`` by default), and every collection tags with the copy
on disk. ``warninglists_exclude`` names lists to leave out, by their directory name under ``lists/``.

A match is information, never a verdict. Most agents run at the cloud providers those lists
describe, so nothing is hidden: the host keeps its place in every list and feed, its record names the
warning lists it is in, and the MISP feed clears ``to_ids`` on it, as MISP does on import. A host
proven harmless goes in signatures/false_positives.yaml, by hand.

Matching follows MISP, for the attribute types the MISP feed exports: an IP is ``ip-dst``, a host name
``domain`` or ``hostname``.

    cidr       the IP is inside one of the networks
    string     exact value (case ignored for names)
    hostname   the name, or one of its parent domains, is listed (``.example.com`` = ``example.com``)
    substring  a listed value is part of the IP or the name
    regex      a listed /pattern/flags matches
"""
from __future__ import annotations

import bisect
import ipaddress
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .db import client
from .default import get_homedir
from .default.config import get_config
from .default.logging import get_logger

logger = get_logger("warninglists")

DEFAULT_DIR = "data/misp-warninglists"
DEFAULT_REPO = "https://github.com/MISP/misp-warninglists.git"
IP_ATTRS = {"ip-dst"}
NAME_ATTRS = {"domain", "hostname"}
Hit = dict[str, str]


class WarninglistError(RuntimeError):
    """The lists could not be fetched."""


def _conf(entry: str, default: Any) -> Any:
    value = get_config("generic", entry, quiet=True)
    return default if value in (None, "") else value


def settings() -> dict[str, Any]:
    folder = Path(str(_conf("warninglists_dir", DEFAULT_DIR))).expanduser()
    if not folder.is_absolute():
        folder = get_homedir() / folder
    exclude = _conf("warninglists_exclude", [])
    if isinstance(exclude, str):
        exclude = [x.strip() for x in exclude.split(",")]
    return {"dir": folder, "repo": str(_conf("warninglists_repo", DEFAULT_REPO)), "exclude": {str(x) for x in exclude if str(x).strip()}}


def _git(*args: str) -> str:
    try:
        out = subprocess.run(["git", *args], check=True, capture_output=True, text=True, timeout=900)
    except (OSError, subprocess.SubprocessError) as e:
        detail = getattr(e, "stderr", "") or str(e)
        raise WarninglistError(f"git {args[0] if args[0] != '-C' else args[2]} failed: {detail.strip()[:300]}") from e
    return out.stdout.strip()


def update(cfg: dict[str, Any] | None = None) -> str:
    """Clone the lists on the first run, pull them afterwards. Returns the commit on disk."""
    cfg = cfg or settings()
    folder: Path = cfg["dir"]
    if (folder / ".git").is_dir():
        _git("-C", str(folder), "pull", "--ff-only", "--quiet")
    elif folder.exists() and any(folder.iterdir()):
        raise WarninglistError(f"{folder} exists and is not a git clone: move it away or set warninglists_dir")
    else:
        folder.parent.mkdir(parents=True, exist_ok=True)
        _git("clone", "--quiet", "--depth", "1", cfg["repo"], str(folder))
    return commit(folder)


def commit(folder: Path) -> str:
    try:
        return _git("-C", str(folder), "log", "-1", "--format=%h %cs")
    except WarninglistError:
        return ""


def lists(cfg: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """(directory name, list.json) of every list on disk, the excluded ones left out. One list in memory at a time."""
    root = cfg["dir"] / "lists"
    for path in sorted(root.glob("*/list.json")):
        if path.parent.name in cfg["exclude"]:
            continue
        try:
            with path.open(encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            logger.warning("warning list %s skipped: %s", path.parent.name, e)
            continue
        if isinstance(data, dict) and isinstance(data.get("list"), list):
            yield path.parent.name, data


def _host(v: str) -> str:
    v = v.strip().lower()
    if v.startswith("*."):
        v = v[2:]
    return v.strip(".")


def _regex(v: str) -> re.Pattern[str] | None:
    m = re.fullmatch(r"/(.*)/([a-zA-Z]*)", v.strip(), re.S)
    if not m:
        return None
    flags = 0
    for letter in m.group(2):
        flags |= {"i": re.I, "m": re.M, "s": re.S, "x": re.X}.get(letter, 0)
    try:
        return re.compile(m.group(1), flags)
    except re.error:
        return None


class _Networks:
    """Collapsed networks of one list, searched by bisection."""

    def __init__(self, values: list[Any]) -> None:
        nets: dict[int, list[Any]] = {4: [], 6: []}
        for v in values:
            try:
                n = ipaddress.ip_network(str(v).strip(), strict=False)
            except ValueError:
                continue
            nets[n.version].append(n)
        self.starts: dict[int, list[int]] = {}
        self.ends: dict[int, list[int]] = {}
        for version, items in nets.items():
            merged = list(ipaddress.collapse_addresses(items))  # sorted, without overlaps
            self.starts[version] = [int(n.network_address) for n in merged]
            self.ends[version] = [int(n.broadcast_address) for n in merged]

    def __contains__(self, ip: Any) -> bool:
        starts = self.starts.get(ip.version) or []
        i = bisect.bisect_right(starts, int(ip)) - 1
        return i >= 0 and int(ip) <= self.ends[ip.version][i]


def match(ips: list[str], names: list[str], cfg: dict[str, Any] | None = None) -> tuple[dict[str, list[Hit]], dict[str, list[Hit]], dict[str, Any]]:
    """({ip: hits}, {name: hits}, report). A hit is {"id": directory name, "name": title of the list}."""
    cfg = cfg or settings()
    addrs = {}
    for ip in ips:
        try:
            addrs[ip] = ipaddress.ip_address(ip)
        except ValueError:
            continue
    names = sorted({_host(n) for n in names if n})
    parents: dict[str, list[str]] = {}  # every parent domain of a tracked name -> the tracked names under it
    for n in names:
        labels = n.split(".")
        for i in range(len(labels)):
            parents.setdefault(".".join(labels[i:]), []).append(n)
    ip_hits: dict[str, list[Hit]] = {}
    name_hits: dict[str, list[Hit]] = {}
    report: dict[str, Any] = {"lists": 0, "used": 0, "hits": {}, "skipped": []}
    for lid, data in lists(cfg):
        report["lists"] += 1
        kind = str(data.get("type") or "string")
        attrs = set(data.get("matching_attributes") or [])
        on_ips, on_names = bool(attrs & IP_ATTRS) or (not attrs and kind == "cidr"), bool(attrs & NAME_ATTRS) or (not attrs and kind != "cidr")
        if not (on_ips or on_names):
            continue
        report["used"] += 1
        hit: Hit = {"id": lid, "name": str(data.get("name") or lid)}
        values = [v if isinstance(v, str) else str(v) for v in data["list"] if v is not None]
        found_ips: set[str] = set()
        found_names: set[str] = set()
        if kind == "cidr":
            if on_ips:
                nets = _Networks(values)
                found_ips = {ip for ip, a in addrs.items() if a in nets}
        elif kind == "regex":
            patterns = [p for p in map(_regex, values) if p]
            if len(patterns) < len(values):
                report["skipped"].append(f"{lid}: {len(values) - len(patterns)} patterns not readable")
            if on_ips:
                found_ips = {ip for ip in addrs if any(p.search(ip) for p in patterns)}
            if on_names:
                found_names = {n for n in names if any(p.search(n) for p in patterns)}
        elif kind == "substring":
            low = [v.strip().lower() for v in values if v.strip()]
            if on_ips:
                found_ips = {ip for ip in addrs if any(v in ip for v in low)}
            if on_names:
                found_names = {n for n in names if any(v in n for v in low)}
        else:  # string and hostname: look each listed value up among the tracked ones, without indexing the list
            if on_ips:
                for v in values:
                    s = v.strip()
                    if ":" in s and s not in addrs:  # IPv6 written another way
                        try:
                            s = str(ipaddress.ip_address(s))
                        except ValueError:
                            continue
                    if s in addrs:
                        found_ips.add(s)
            if on_names:
                exact = set(names)
                for v in values:
                    s = _host(v)
                    if kind == "hostname" and s in parents:
                        found_names.update(parents[s])
                    elif kind != "hostname" and s in exact:
                        found_names.add(s)
        for ip in found_ips:
            ip_hits.setdefault(ip, []).append(hit)
        for n in found_names:
            name_hits.setdefault(n, []).append(hit)
        if found_ips or found_names:
            report["hits"][lid] = {"ips": len(found_ips), "names": len(found_names)}
    return ip_hits, name_hits, report


def apply(hosts: dict[str, dict[str, Any]] | None = None, domains: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """Tag the whole history in the store, and the records of an ingestion not stored yet (``warninglists`` key).

    Without lists on disk, nothing changes: the tags already stored stay."""
    cfg = settings()
    if not (cfg["dir"] / "lists").is_dir():
        logger.info("no MISP warning lists in %s: run `poetry run update-warninglists`", cfg["dir"])
        return {"lists": 0}
    r = client("hosts")
    stored_ips = r.zrangebyscore("hosts", "-inf", "+inf")
    stored_names = r.zrangebyscore("domains", "-inf", "+inf")
    ip_hits, name_hits, report = match(sorted(set(stored_ips) | set(hosts or {})), sorted(set(stored_names) | set(domains or {})), cfg)
    for ip, h in (hosts or {}).items():
        h["warninglists"] = ip_hits.get(ip, [])
    for name, d in (domains or {}).items():
        d["warninglists"] = name_hits.get(_host(name), [])
    p = r.pipeline()
    for n, ip in enumerate(stored_ips, 1):
        if ip in ip_hits:
            p.hset(f"host:{ip}", mapping={"warninglists": json.dumps(ip_hits[ip], ensure_ascii=False)})
        else:
            p.hdel(f"host:{ip}", "warninglists")
        if n % 2000 == 0:
            p.execute()
    for n, name in enumerate(stored_names, 1):
        if _host(name) in name_hits:
            p.hset(f"domain:{name}", mapping={"warninglists": json.dumps(name_hits[_host(name)], ensure_ascii=False)})
        else:
            p.hdel(f"domain:{name}", "warninglists")
        if n % 2000 == 0:
            p.execute()
    p.execute()
    unknown = sorted(cfg["exclude"] - {x.parent.name for x in (cfg["dir"] / "lists").glob("*/list.json")})
    if unknown:
        logger.warning("warninglists_exclude names lists that do not exist: %s", ", ".join(unknown))
    report.update(ips=len(ip_hits), names=len(name_hits), excluded=sorted(cfg["exclude"]), commit=commit(cfg["dir"]))
    client("config").hset("meta", mapping={"warninglists": json.dumps({k: report[k] for k in ("commit", "lists", "used", "ips", "names", "excluded")}),
                                           "annotated_at": datetime.now(timezone.utc).isoformat(timespec="microseconds")})
    for line in report["skipped"]:
        logger.warning("warning list %s", line)
    logger.info("MISP warning lists %s: %s read (%s excluded), %s apply to IPs or names; %s IPs and %s names tagged",
                report["commit"] or "?", report["lists"], len(cfg["exclude"]), report["used"], len(ip_hits), len(name_hits))
    return report
