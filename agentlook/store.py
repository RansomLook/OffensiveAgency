"""Read and write tracker records in Valkey.

HOSTS    host:<ip>            hash (scalars + JSON fields; ``warninglists`` written by agentlook.warninglists)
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

False positives (signatures/false_positives.yaml) are applied here, when the store is read: the
lists, day sets, clusters, domains and relations leave them out; ``get_host`` and ``get_domain``
still return them, with a ``false_positive`` entry. Nothing is written or deleted for them.
"""
from __future__ import annotations

import json
import sys
from datetime import date
from typing import Any

from . import graph
from .db import client
from .signatures import load_false_positives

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
        if "warninglists" in h:  # set by agentlook.warninglists; left alone otherwise
            row["warninglists"] = json.dumps(h["warninglists"], ensure_ascii=False)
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
        row = {"name": name, "tools": json.dumps(d["tools"]), "ips": json.dumps(d["ips"]),
               "first_seen": min(filter(None, [old.get(name), d["first_seen"]])),
               "last_seen": d["last_seen"], "behind_cdn": "1" if d["behind_cdn"] else ""}
        if "warninglists" in d:
            row["warninglists"] = json.dumps(d["warninglists"], ensure_ascii=False)
        p.hset(f"domain:{name}", mapping=row)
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
    """Every relation of the graph: {type: {"<source>\t<target>": record}}, false positives left out."""
    r = client("hosts")
    hide = fp_entities()

    def shown(key: str) -> bool:
        return not hide or not any(n in hide for n in key.split(graph.SEP, 1))

    return {rtype: {k: json.loads(v) for k, v in r.hgetall(f"rel:{rtype}").items() if shown(k)} for rtype in graph.RELATION_TYPES}


def fp_ips() -> dict[str, dict[str, str]]:
    """Confirmed false positive IPs: {ip: {"confirmed", "reason"}}."""
    return load_false_positives()["ips"]


def fp_domains() -> dict[str, dict[str, str]]:
    """Confirmed false positive host names: {name: {"confirmed", "reason"}}."""
    return load_false_positives()["domains"]


def fp_entities() -> set[str]:
    """Graph identifiers of the false positives (``ip:<address>``, ``domain:<name>``)."""
    return {graph.eid("ip", ip) for ip in fp_ips()} | {graph.eid("domain", n) for n in fp_domains()}


def _hidden(key: str, low: Any = "-inf") -> set[str]:
    """False positive IPs that a zset holds with a score of at least ``low``."""
    fps = list(fp_ips())
    if not fps:
        return set()
    p = client("hosts").pipeline()
    for ip in fps:
        p.zscore(key, ip)
    floor = float("-inf") if low == "-inf" else float(low)
    return {ip for ip, sc in zip(fps, p.execute()) if sc is not None and float(sc) >= floor}


def count(key: str) -> int:
    """Members of a host zset, false positives left out."""
    return client("hosts").zcard(key) - len(_hidden(key))


def _load(row: dict[str, str]) -> dict[str, Any]:
    h: dict[str, Any] = dict(row)
    for k in JSON_FIELDS:
        h[k] = json.loads(row[k]) if row.get(k) else []
    h["warninglists"] = json.loads(row["warninglists"]) if row.get("warninglists") else []
    entry = fp_ips().get(h.get("ip", ""))
    if entry:
        h["false_positive"] = dict(entry)
    elif fp_domains() and h["domains"]:  # a real host keeps its other names
        h["domains"] = [d for d in h["domains"] if not (isinstance(d, dict) and d.get("name") in fp_domains())]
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
    hidden = _hidden(key, low)
    if hidden:  # a handful at most: read the whole range and drop them, so that totals and pages agree
        every = [ip for ip in r.zrevrangebyscore(key, "+inf", low) if ip not in hidden]
        return len(every), get_hosts(every[start:start + count])
    total = r.zcount(key, low, "+inf")
    ips = r.zrevrangebyscore(key, "+inf", low, start=start, num=count)
    return total, get_hosts(ips)


def ordered_ips(key: str = "hosts", since_day: str | None = None, count: int = 100000) -> list[str]:
    """IPs of a zset, most recently seen first, false positives left out: the order and the content of latest()."""
    r = client("hosts")
    low = _score(since_day) if since_day else "-inf"
    hidden = _hidden(key, low)
    if hidden:
        return [ip for ip in r.zrevrangebyscore(key, "+inf", low) if ip not in hidden][:count]
    return list(r.zrevrangebyscore(key, "+inf", low, start=0, num=count))


def members(key: str, since_day: str | None = None) -> list[str]:
    low = _score(since_day) if since_day else "-inf"
    fps = fp_ips()
    return [ip for ip in client("hosts").zrangebyscore(key, low, "+inf") if ip not in fps]


def get_domains(since_day: str | None = None, tool: str = "") -> list[dict[str, Any]]:
    """Host names seen by ctiurl, most recently seen first."""
    r = client("hosts")
    low = _score(since_day) if since_day else "-inf"
    names = r.zrevrangebyscore("domains", "+inf", low)
    p = r.pipeline()
    for name in names:
        p.hgetall(f"domain:{name}")
    out = []
    fps, fpd = fp_ips(), fp_domains()
    for row in p.execute():
        if not row or row.get("name") in fpd:
            continue
        row["tools"], row["ips"] = json.loads(row["tools"]), [ip for ip in json.loads(row["ips"]) if ip not in fps]
        row["warninglists"] = json.loads(row["warninglists"]) if row.get("warninglists") else []
        if not tool or tool in row["tools"]:
            out.append(row)
    return out


def get_domain(name: str) -> dict[str, Any] | None:
    """One host name as stored, false positive or not (``false_positive`` set when it is one)."""
    row = client("hosts").hgetall(f"domain:{name}")
    if not row:
        return None
    row["tools"], row["ips"] = json.loads(row["tools"]), json.loads(row["ips"])
    row["warninglists"] = json.loads(row["warninglists"]) if row.get("warninglists") else []
    entry = fp_domains().get(name)
    if entry:
        row["false_positive"] = dict(entry)
    else:
        row["ips"] = [ip for ip in row["ips"] if ip not in fp_ips()]
    return row


def cluster_ips(slug: str) -> list[str]:
    fps = fp_ips()
    return sorted(ip for ip in client("clusters").smembers(f"cluster:{slug}") if ip not in fps)


def host_days(ip: str, slugs: list[str], days: list[str]) -> dict[str, list[str]]:
    """Days on which each tool was seen on one IP (a false positive keeps its history on its own page)."""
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
    fps = fp_ips()
    out: dict[str, dict[str, tuple[str, ...]]] = {}
    for d in days:
        out[d] = {s: tuple(sys.intern(ip) for ip in ips) for s in slugs if (ips := set(next(hits)) - fps.keys())}
    return out


def external_only_days(days: list[str]) -> list[set[str]]:
    """For each day, the IPs that the external source saw and ONYPHE did not."""
    p = client("stats").pipeline()
    for d in days:
        p.smembers(f"xday:{d}")
        p.smembers(f"oday:{d}")
    hits = p.execute()
    fps = fp_ips().keys()
    return [set(hits[2 * i]) - set(hits[2 * i + 1]) - fps for i in range(len(days))]


def days_sources(days: list[str]) -> dict[str, tuple[frozenset[str], frozenset[str]]]:
    """For each day, the IPs seen by ONYPHE and the IPs seen by the external source."""
    p = client("stats").pipeline()
    for d in days:
        p.smembers(f"oday:{d}")
        p.smembers(f"xday:{d}")
    hits = p.execute()
    fps = fp_ips().keys()
    return {d: (frozenset(set(hits[2 * i]) - fps), frozenset(set(hits[2 * i + 1]) - fps)) for i, d in enumerate(days)}


def day_members(day: str, slugs: list[str]) -> dict[str, set[str]]:
    """IPs seen on one day, per tool."""
    p = client("stats").pipeline()
    for s in slugs:
        p.smembers(f"day:{day}:{s}")
    fps = fp_ips().keys()
    return {s: set(ips) - fps for s, ips in zip(slugs, p.execute())}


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
