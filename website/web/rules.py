"""The detection rules of ``rules/`` (Suricata, Sigma, YARA), grouped by the agent page they point to.

The published files are the only source: a Suricata rule names its agent with
``reference:url,www.offensive.agency/agent/<slug>``, a Sigma rule in ``references`` and a YARA
file in ``reference``. A rule that points to no agent page (family rules, tools not listed on
the site) goes to ``other``. Read once per worker: the files only change with a deployment.
"""
from __future__ import annotations

import io
import re
import zipfile
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from agentlook.default import get_homedir

KINDS = ("suricata", "sigma", "yara")
SUFFIXES = {".rules", ".yml", ".yar", ".md"}
SURICATA = "suricata/offensive-agency.rules"
ARCHIVE = "offensive-agency-rules.zip"
_AGENT = re.compile(r"offensive\.agency/agent/([a-z0-9-]+)")


def rules_dir() -> Path:
    return get_homedir() / "rules"


def _natural(path: Path) -> tuple[str, int]:
    m = re.match(r"(.*?)_(\d+)$", path.stem)
    return (m.group(1), int(m.group(2))) if m else (path.stem, 0)


def _empty() -> dict[str, list[dict[str, Any]]]:
    return {k: [] for k in KINDS}


@lru_cache(maxsize=None)
def load() -> dict[str, Any]:
    """{"agents": {slug: {kind: [rule, ...]}}, "other": {kind: [...]}, "counts": {kind: n}}."""
    base = rules_dir()
    out: dict[str, Any] = {"agents": {}, "other": _empty(), "counts": dict.fromkeys(KINDS, 0)}

    def put(text: str, kind: str, item: dict[str, Any]) -> None:
        m = _AGENT.search(text)
        bucket = out["agents"].setdefault(m.group(1), _empty()) if m else out["other"]
        bucket[kind].append(item)

    sur = base / SURICATA
    if sur.is_file():
        for line in sur.read_text(encoding="utf-8").splitlines():
            if not line.startswith("alert"):
                continue
            msg = re.search(r'msg:"OFFENSIVE-AGENCY ([^"]+)"', line)
            sid = re.search(r"sid:(\d+);", line)
            put(line, "suricata", {"title": msg.group(1) if msg else "", "sid": sid.group(1) if sid else "", "text": line})
            out["counts"]["suricata"] += 1
    for f in sorted((base / "sigma").glob("*.yml"), key=_natural):
        text = f.read_text(encoding="utf-8")
        try:
            d = yaml.safe_load(text) or {}
        except yaml.YAMLError:
            continue
        refs = " ".join(str(r) for r in d.get("references") or [])
        put(refs, "sigma", {"title": str(d.get("title") or f.stem), "level": str(d.get("level") or ""), "file": f.name, "text": text,
                            "logsource": d.get("logsource") or {}, "fields": sorted(_fields(d.get("detection") or {}))})
        out["counts"]["sigma"] += 1
    for f in sorted((base / "yara").glob("*.yar")):
        text = f.read_text(encoding="utf-8")
        names = re.findall(r"^\s*rule\s+(\w+)", text, re.M)
        put(text, "yara", {"title": f.stem, "rules": names, "file": f.name, "text": text})
        out["counts"]["yara"] += len(names)
    return out


def _fields(detection: dict[str, Any]) -> set[str]:
    """Field names a Sigma detection tests, without their modifiers."""
    out: set[str] = set()

    def walk(x: Any) -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                if k != "condition" and isinstance(k, str):
                    if not isinstance(v, dict) and not (isinstance(v, list) and v and isinstance(v[0], dict)):
                        out.add(k.split("|")[0])
                    walk(v)
        elif isinstance(x, list):
            for i in x:
                walk(i)
    walk({k: v for k, v in detection.items() if k != "condition"})
    return out


def sigma_sources() -> list[dict[str, Any]]:
    """Sigma rules per log source (category, or service when there is none), with the products and the fields they use."""
    groups: dict[str, dict[str, Any]] = {}
    data = load()
    for bucket in [*data["agents"].values(), data["other"]]:
        for r in bucket["sigma"]:
            ls = r["logsource"]
            key = str(ls.get("category") or ls.get("service") or ls.get("product") or "other")
            g = groups.setdefault(key, {"source": key, "rules": 0, "products": set(), "fields": {}})
            g["rules"] += 1
            if ls.get("product"):
                g["products"].add(str(ls["product"]))
            for f in r["fields"]:
                g["fields"][f] = g["fields"].get(f, 0) + 1
    rows = sorted(groups.values(), key=lambda g: (-g["rules"], g["source"]))
    for g in rows:
        g["products"] = sorted(g["products"])
        g["fields"] = [f for f, _ in sorted(g["fields"].items(), key=lambda kv: (-kv[1], kv[0]))]
    return rows


def for_agent(slug: str) -> dict[str, list[dict[str, Any]]]:
    return load()["agents"].get(slug) or {}


def total(bucket: dict[str, list[dict[str, Any]]]) -> int:
    """Rules in a bucket; a YARA file counts its rules."""
    return len(bucket.get("suricata", [])) + len(bucket.get("sigma", [])) + sum(len(y["rules"]) for y in bucket.get("yara", []))


def suricata_of(slug: str) -> str | None:
    rows = for_agent(slug).get("suricata")
    if not rows:
        return None
    head = (f"# offensive.agency - Suricata rules for /agent/{slug}, taken from {SURICATA}.\n"
            "# Author: RansomLook Team. Licence: CC BY 4.0, see rules/README.md. Tested on synthetic traffic only.\n")
    return head + "\n".join(r["text"] for r in rows) + "\n"


@lru_cache(maxsize=256)
def agent_archive(slug: str) -> bytes | None:
    """The Suricata, Sigma and YARA rules of one agent and the README, in one zip."""
    bucket = for_agent(slug)
    if not total(bucket):
        return None
    top, buf = f"offensive-agency-rules-{slug}/", io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        sur = suricata_of(slug)
        if sur:
            z.writestr(top + f"suricata/{slug}.rules", sur)
        for kind in ("sigma", "yara"):
            for r in bucket.get(kind, []):
                z.writestr(top + f"{kind}/{r['file']}", r["text"])
        readme = rules_dir() / "README.md"
        if readme.is_file():
            z.write(readme, top + "README.md")
    return buf.getvalue()


@lru_cache(maxsize=1)
def archive() -> bytes:
    """Every rule file and the README in one zip, built once per worker."""
    base, buf = rules_dir(), io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(base.rglob("*")):
            if f.is_file() and f.suffix in SUFFIXES:
                z.write(f, "offensive-agency-rules/" + f.relative_to(base).as_posix())
    return buf.getvalue()
