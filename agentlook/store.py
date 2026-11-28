"""Read and write tracker records in Valkey.

HOSTS    host:<ip>            hash (scalars + JSON fields)
         hosts                zset ip -> last_seen (epoch day), every tracked IP
         tool:<slug>          zset ip -> last_seen, per tool
         idx:c2 / idx:multi   sets of IPs with a C2 / with two tools or more
         domain:<name>        hash, one per host name seen by ctiurl
         domains              zset name -> last_seen
SERVICES svc:<ip>             JSON list of services
CLUSTERS cluster:<slug>       set of IPs
GRAPH    rel:<TYPE>           hash "<source>\t<target>" -> JSON relation record (agentlook.graph), never deleted
STATS    day:<day>:<slug>     set of IPs seen that day for that tool
         oday:<day>           set of IPs seen that day by ONYPHE (the external source left out)
         xday:<day>           set of IPs seen that day by the external source
         days                 set of known days
         summary              JSON, precomputed by agentlook.stats
CONFIG   meta                 hash (last_ingest, raw_dir...)
"""
from __future__ import annotations

import json
import sys
from datetime import date
from typing import Any

from . import graph
from .db import client

JSON_FIELDS = ("tools", "families", "ports", "titles", "c2", "classes", "clusters", "rdns", "domains", "sources")


def _score(day: str) -> int:
    try:
        return date.fromisoformat(day).toordinal()
    except ValueError:
        return 0  # undated (a service seen without a day): sorted last


def save(hosts: dict[str, dict[str, Any]], services: dict[str, list[dict[str, Any]]], meta: dict[str, str],
         domains: dict[str, dict[str, Any]] | None = None) -> None:
    """Merge one ingestion into the store. Never deletes: history must outlive the ONYPHE window."""
    rh, rs, rc, rt = client("hosts"), client("services"), client("clusters"), client("stats")
    if not client("config").hget("meta", "relations_since"):
        # first run with the relationship graph: seed it from what the store already holds,
        # before this ingestion overwrites the host records
        rebuild_relations()
        meta = {**meta, "relations_since": date.today().isoformat()}
    old_first = {}
    ips = list(hosts)
    for i in range(0, len(ips), 500):
        p = rh.pipeline()
        for ip in ips[i:i + 500]:
            p.hget(f"host:{ip}", "first_seen")
        old_first.update(zip(ips[i:i + 500], p.execute()))
    ph, ps, pc, pt = rh.pipeline(), rs.pipeline(), rc.pipeline(), rt.pipeline()
    for n, (ip, h) in enumerate(hosts.items(), 1):
        first = min(filter(None, [old_first.get(ip), h["first_seen"]]))
        row = {"ip": ip, "asn": h["asn"] or "", "org": h["org"] or "", "country": h["country"] or "",
               "first_seen": first, "last_seen": h["last_seen"], "kind": h.get("kind", "hosting")}
        for k in JSON_FIELDS:
            row[k] = json.dumps(h.get(k, []), ensure_ascii=False)
        ph.hset(f"host:{ip}", mapping=row)
        score = _score(h["last_seen"])
        ph.zadd("hosts", {ip: score})
        for slug in h["tools"]:
            ph.zadd(f"tool:{slug}", {ip: score})
        (ph.sadd if h.get("c2") else ph.srem)("idx:c2", ip)
        (ph.sadd if len(h["tools"]) >= 2 else ph.srem)("idx:multi", ip)
        ps.set(f"svc:{ip}", json.dumps(services.get(ip, []), ensure_ascii=False))
        for slug in h.get("clusters", []):
            pc.sadd(f"cluster:{slug}", ip)
        for slug, days in h["days"].items():
            for day in days:
                pt.sadd(f"day:{day}:{slug}", ip)
                pt.sadd("days", day)
        onyphe_days = h.get("_days_onyphe")
        if onyphe_days is None:  # the external source never saw this host
            onyphe_days = {d for days in h["days"].values() for d in days}
        for day in onyphe_days:
            pt.sadd(f"oday:{day}", ip)
        for day in h.get("_days_external", ()):
            pt.sadd(f"xday:{day}", ip)
        if n % 500 == 0:
            for p in (ph, ps, pc, pt):
                p.execute()
    for p in (ph, ps, pc, pt):
        p.execute()
    names = list(domains or {})
    p = rh.pipeline()
    for name in names:
        p.hget(f"domain:{name}", "first_seen")
    old = dict(zip(names, p.execute()))
    for name in names:
        d = (domains or {})[name]
        p.hset(f"domain:{name}", mapping={"name": name, "tools": json.dumps(d["tools"]), "ips": json.dumps(d["ips"]),
                                          "first_seen": min(filter(None, [old.get(name), d["first_seen"]])),
                                          "last_seen": d["last_seen"], "behind_cdn": "1" if d["behind_cdn"] else ""})
        p.zadd("domains", {name: _score(d["last_seen"])})
    p.execute()
    save_relations(graph.relations(hosts, services, domains))
    client("config").hset("meta", mapping=meta)


def save_relations(fresh: dict[str, dict[str, dict[str, Any]]]) -> int:
    """Merge relation records into the graph. Returns the number written."""
    r = client("hosts")
    written = 0
    for rtype, recs in fresh.items():
        stored = {k: json.loads(v) for k, v in r.hgetall(f"rel:{rtype}").items() if k in recs}
        rows = list(graph.merge(stored, recs).items())
        for i in range(0, len(rows), 2000):
            r.hset(f"rel:{rtype}", mapping={k: json.dumps(v, ensure_ascii=False, separators=(",", ":")) for k, v in rows[i:i + 2000]})
        written += len(rows)
    return written


def rebuild_relations() -> int:
    """Seed the graph from the stored hosts, services and domains (whole history)."""
    r, rs = client("hosts"), client("services")
    ips = r.zrangebyscore("hosts", "-inf", "+inf")
    hosts = {h["ip"]: h for h in get_hosts(ips)}
    p = rs.pipeline()
    for ip in hosts:
        p.get(f"svc:{ip}")
    services = {ip: json.loads(raw) if raw else [] for ip, raw in zip(hosts, p.execute())}
    return save_relations(graph.relations(hosts, services, {d["name"]: d for d in get_domains(None)}))


def relations_all() -> dict[str, dict[str, dict[str, Any]]]:
    """Every relation of the graph: {type: {"<source>\t<target>": record}}."""
    r = client("hosts")
    return {rtype: {k: json.loads(v) for k, v in r.hgetall(f"rel:{rtype}").items()} for rtype in graph.RELATION_TYPES}


def _load(row: dict[str, str]) -> dict[str, Any]:
    h: dict[str, Any] = dict(row)
    for k in JSON_FIELDS:
        h[k] = json.loads(row[k]) if row.get(k) else []
    return h


def get_host(ip: str) -> dict[str, Any] | None:
    row = client("hosts").hgetall(f"host:{ip}")
    return _load(row) if row else None


def get_hosts(ips: list[str]) -> list[dict[str, Any]]:
    p = client("hosts").pipeline()
    for ip in ips:
        p.hgetall(f"host:{ip}")
    return [_load(r) for r in p.execute() if r]


def get_services(ip: str) -> list[dict[str, Any]]:
    raw = client("services").get(f"svc:{ip}")
    return json.loads(raw) if raw else []


def latest(key: str = "hosts", since_day: str | None = None, start: int = 0, count: int = 100) -> tuple[int, list[dict[str, Any]]]:
    """Hosts of a zset, most recently seen first. Returns (total, page)."""
    r = client("hosts")
    low = _score(since_day) if since_day else "-inf"
    total = r.zcount(key, low, "+inf")
    ips = r.zrevrangebyscore(key, "+inf", low, start=start, num=count)
    return total, get_hosts(ips)


def members(key: str, since_day: str | None = None) -> list[str]:
    low = _score(since_day) if since_day else "-inf"
    return client("hosts").zrangebyscore(key, low, "+inf")


def get_domains(since_day: str | None = None, tool: str = "") -> list[dict[str, Any]]:
    """Host names seen by ctiurl, most recently seen first."""
    r = client("hosts")
    low = _score(since_day) if since_day else "-inf"
    names = r.zrevrangebyscore("domains", "+inf", low)
    p = r.pipeline()
    for name in names:
        p.hgetall(f"domain:{name}")
    out = []
    for row in p.execute():
        if not row:
            continue
        row["tools"], row["ips"] = json.loads(row["tools"]), json.loads(row["ips"])
        if not tool or tool in row["tools"]:
            out.append(row)
    return out


def cluster_ips(slug: str) -> list[str]:
    return sorted(client("clusters").smembers(f"cluster:{slug}"))


def host_days(ip: str, slugs: list[str], days: list[str]) -> dict[str, list[str]]:
    """Days on which each tool was seen on one IP."""
    p = client("stats").pipeline()
    for s in slugs:
        for d in days:
            p.sismember(f"day:{d}:{s}", ip)
    hits = p.execute()
    return {s: [d for j, d in enumerate(days) if hits[i * len(days) + j]] for i, s in enumerate(slugs)}


def days_members(days: list[str], slugs: list[str]) -> dict[str, dict[str, tuple[str, ...]]]:
    """IPs seen on each day, per tool: {day: {slug: (ip, ...)}}. Empty sets are left out."""
    p = client("stats").pipeline()
    for d in days:
        for s in slugs:
            p.smembers(f"day:{d}:{s}")
    hits = iter(p.execute())
    out: dict[str, dict[str, tuple[str, ...]]] = {}
    for d in days:
        out[d] = {s: tuple(sys.intern(ip) for ip in ips) for s in slugs if (ips := next(hits))}
    return out


def external_only_days(days: list[str]) -> list[set[str]]:
    """For each day, the IPs that the external source saw and ONYPHE did not."""
    p = client("stats").pipeline()
    for d in days:
        p.smembers(f"xday:{d}")
        p.smembers(f"oday:{d}")
    hits = p.execute()
    return [set(hits[2 * i]) - set(hits[2 * i + 1]) for i in range(len(days))]


def days_sources(days: list[str]) -> dict[str, tuple[frozenset[str], frozenset[str]]]:
    """For each day, the IPs seen by ONYPHE and the IPs seen by the external source."""
    p = client("stats").pipeline()
    for d in days:
        p.smembers(f"oday:{d}")
        p.smembers(f"xday:{d}")
    hits = p.execute()
    return {d: (frozenset(hits[2 * i]), frozenset(hits[2 * i + 1])) for i, d in enumerate(days)}


def day_members(day: str, slugs: list[str]) -> dict[str, set[str]]:
    """IPs seen on one day, per tool."""
    p = client("stats").pipeline()
    for s in slugs:
        p.smembers(f"day:{day}:{s}")
    return dict(zip(slugs, p.execute()))


def meta() -> dict[str, str]:
    return client("config").hgetall("meta")


def summary() -> dict[str, Any]:
    raw = client("stats").get("summary")
    if not raw:
        return {}
    s = json.loads(raw)
    # A tool added to sigs.yaml after the last collection has no entry yet: show it with zeros.
    from .signatures import tools
    for slug, tool in tools().items():
        s.setdefault("tools", {}).setdefault(slug, {"name": tool["name"], "active": 0, "confirmed": 0, "total": 0, "new": 0,
                                                    "countries": [], "orgs": [], "ports": []})
        s.setdefault("series", {}).setdefault(slug, [0] * len(s.get("days", [])))
    return s
