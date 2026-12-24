"""Load the tool fingerprints and the cluster rules."""
from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

_DIR = Path(__file__).resolve().parent


@lru_cache(maxsize=None)
def load_sigs() -> dict[str, Any]:
    with (_DIR / "sigs.yaml").open(encoding="utf-8") as f:
        return yaml.safe_load(f)


@lru_cache(maxsize=None)
def load_clusters() -> dict[str, Any]:
    with (_DIR / "clusters.yaml").open(encoding="utf-8") as f:
        return yaml.safe_load(f)["clusters"]


@lru_cache(maxsize=None)
def load_networks() -> dict[str, Any]:
    with (_DIR / "networks.yaml").open(encoding="utf-8") as f:
        return yaml.safe_load(f)


def tools() -> dict[str, Any]:
    return load_sigs()["tools"]


@lru_cache(maxsize=None)
def load_false_positives() -> dict[str, dict[str, dict[str, str]]]:
    """Confirmed false positives (false_positives.yaml, may be absent): {"ips": {ip: entry}, "domains": {name: entry}}.

    An entry is {"confirmed": day, "reason": text}. A malformed entry stops the load: a typo must not
    silently leave a false positive in the feeds."""
    out: dict[str, dict[str, dict[str, str]]] = {"ips": {}, "domains": {}}
    path = _DIR / "false_positives.yaml"
    if not path.exists():
        return out
    with path.open(encoding="utf-8") as f:
        rows = (yaml.safe_load(f) or {}).get("false_positives") or []
    for row in rows:
        if not isinstance(row, dict) or ("ip" in row) == ("domain" in row):
            raise ValueError(f"false_positives.yaml: each entry needs one ip or one domain, got {row!r}")
        entry = {"confirmed": str(row.get("confirmed") or ""), "reason": str(row.get("reason") or "Confirmed false positive.").strip()}
        if "ip" in row:
            out["ips"][str(ipaddress.ip_address(str(row["ip"]).strip()))] = entry
        else:
            name = str(row["domain"]).strip().lower().rstrip(".")
            if not name or "/" in name or " " in name:
                raise ValueError(f"false_positives.yaml: bad domain {row['domain']!r}")
            out["domains"][name] = entry
    return out


@lru_cache(maxsize=None)
def load_forks() -> dict[str, Any]:
    """Forks read from the GitHub API by tools/update_forks.py (generated file, may be absent)."""
    path = _DIR / "forks.yaml"
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as f:
        return (yaml.safe_load(f) or {}).get("forks") or {}


@lru_cache(maxsize=None)
def load_graphs() -> dict[str, Any]:
    """How-it-works diagrams per tool: static SVG files listed in graphs.yaml (generated file, may be absent)."""
    path = _DIR / "graphs.yaml"
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as f:
        return (yaml.safe_load(f) or {}).get("graphs") or {}


def _github(repo: str) -> bool:
    return repo.replace("-", "").replace("_", "").replace(".", "").replace("/", "", 1).isalnum() and repo.count("/") == 1


def repositories(slug: str) -> dict[str, Any]:
    """Other repositories of a tool: hand-written `related` entries, then its forks.

    A fork is `updated` when it was pushed on a later day than it was made or has five stars or
    more; the others are only counted. Being listed here says nothing about who runs the tool.
    """
    t = tools().get(slug) or catalog()[slug]
    out: dict[str, Any] = {}
    if t.get("repo_note"):
        out["note"] = str(t["repo_note"])
    related = [{"name": str(r.get("name") or r["url"].split("github.com/")[-1]), "url": str(r["url"]), "kind": str(r.get("kind") or "related"),
                **({"note": str(r["note"])} if r.get("note") else {})}
               for r in t.get("related") or [] if str(r.get("url", "")).startswith("https://")]
    if related:
        out["related"] = related
    f = load_forks().get(slug)
    if f:
        rows = [r for r in f.get("forks") or [] if _github(str(r.get("repo", "")))]
        seen = {r["url"].split("github.com/")[-1].lower() for r in related}
        updated = [{"repo": r["repo"], "url": "https://github.com/" + r["repo"], "stars": int(r.get("stars") or 0),
                    "created": str(r.get("created")), "pushed": str(r.get("pushed"))}
                   for r in rows if (str(r.get("pushed")) > str(r.get("created")) or int(r.get("stars") or 0) >= 5) and r["repo"].lower() not in seen]
        out["forks"] = {"checked": str(f.get("checked")), "read": len(rows), "updated": updated}
    return out


TRACE_LABELS = {"user_agents": "User-Agent", "markers": "Markers in requests", "paths": "Paths", "headers": "Headers", "dns": "DNS and callbacks",
                "ports": "Ports", "behaviour": "Behaviour", "other": "Other", "host": "On a machine that runs it",
                "outbound": "Outbound traffic of a machine that runs it"}


# How an agent reaches its victims. "attack", the default, works against running systems over the network and can
# leave traces in their logs. "vulnerability-research" finds and proves flaws in software its operator holds (source
# code, or a product installed in a lab): nothing reaches the victim until a flaw it found is used.
CATEGORIES = {"attack": "Attack", "vulnerability-research": "Vulnerability research"}


def category(slug: str) -> str:
    """Category of a tool, tracked or not; a missing or unknown value is "attack"."""
    t = tools().get(slug) or catalog().get(slug) or {}
    c = str(t.get("category") or "attack")
    return c if c in CATEGORIES else "attack"


@lru_cache(maxsize=None)
def catalog() -> dict[str, Any]:
    """Agents that were reviewed but are not tracked online (no indicators)."""
    path = _DIR / "catalog.yaml"
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as f:
        return (yaml.safe_load(f) or {}).get("tools") or {}


def profile(slug: str) -> dict[str, Any]:
    """Optional description of a tool, tracked or not, normalised: missing keys are left out."""
    t = tools().get(slug) or catalog()[slug]
    out: dict[str, Any] = {}
    if category(slug) != "attack":
        out["category"] = category(slug)
    if t.get("details"):
        out["details"] = [p.strip() for p in str(t["details"]).split("\n") if p.strip()]
    for k in ("exposure", "language", "license", "first_release"):
        if t.get(k):
            out[k] = str(t[k])
    if t.get("capabilities"):
        out["capabilities"] = [str(c) for c in t["capabilities"]]
    given = {k: [str(x) for x in (v if isinstance(v, list) else [v])] for k, v in (t.get("traces") or {}).items() if v}
    traces = {k: given[k] for k in [*(k for k in TRACE_LABELS if k in given), *(k for k in given if k not in TRACE_LABELS)]}
    if traces:
        out["traces"] = traces
    refs = [{"title": str(r.get("title") or r["url"]), "url": str(r["url"])} for r in t.get("references") or []
            if str(r.get("url", "")).startswith(("https://", "http://"))]
    if refs:
        out["references"] = refs
    cov = sorted(({"date": str(c["date"]), "note": str(c["note"])} for c in t.get("coverage") or [] if c.get("date") and c.get("note")),
                 key=lambda c: c["date"])
    if cov:
        out["coverage"] = cov
    repos = repositories(slug)
    if repos:
        out["repositories"] = repos
    return out
