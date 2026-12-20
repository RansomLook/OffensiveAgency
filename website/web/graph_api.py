"""Relationship graph endpoints of the public API (``/api/v1/graph...``).

Built from the relation records of ``agentlook.graph``. The whole graph is read once per
collection and kept in memory; every request then cuts a bounded sub-graph out of it.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import time
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable, Iterator
from urllib.parse import quote
from xml.sax.saxutils import escape, quoteattr

from flask import Response, request

from agentlook import graph as G
from agentlook import store
from agentlook.signatures import category, load_clusters, load_sigs, tools

from . import api
from .api import ApiError, envelope, paged, route

SCHEMA_VERSION = "2"
DEFAULT_NODES, MAX_NODES, MAX_EXPORT_NODES = 150, 600, 5000
MAX_DEPTH = 3
DEFAULT_BATCH, MAX_BATCH = 25, 200          # entities added by one expansion
DEFAULT_HOPS, MAX_HOPS = 4, 6               # path search
DEFAULT_PATHS, MAX_PATHS = 5, 25
PATH_BUDGET_SECONDS = 2.0                   # a path search stops there and says its answer is partial
PATH_MAX_STEPS = 400_000
DEFAULT_THROUGH = ("ip", "domain", "cert", "cluster", "service")   # entity types a path may pass through by default
DIFF_WINDOW, MAX_DIFF_WINDOW = 7, 30        # days ending on each compared date (an IP is scanned about once a week)
MAX_OBSERVATIONS = 400                      # observations listed for one relation
DEFAULT_TYPES = ("agent", "ip", "domain", "asn", "cert", "service", "cluster")
SOURCE_LABELS = {"ctiscan": "ONYPHE ctiscan", "ctiurl": "ONYPHE ctiurl", "external": "external source", "curated": "offensive.agency (curated)"}
SEARCH_ORDER = ("agent", "cluster", "service", "domain", "ip", "asn", "hoster", "cert", "port")
# relations that every host has: they do not make a host worth showing before another
PLAIN_RELATIONS = frozenset({"IN_ASN", "OPERATED_BY", "EXPOSES_PORT"})

api.PARAMS.update({
    "center": ("string", "Entity the graph is centred on, as `type:value`. Without it: the agents and the IPs running two of them or more.", "agent:artex"),
    "depth": ("integer", f"Number of hops walked from the centre, 1 to {MAX_DEPTH}. Default 1. Agents, ASNs, hosters, ports, services and clusters "
                         "are not walked through (they link unrelated hosts) unless they are the centre.", "2"),
    "nodes": ("integer", f"Most nodes returned, 10 to {MAX_NODES} ({MAX_EXPORT_NODES} for the export). Default {DEFAULT_NODES}. "
                         "Hosts with the most relations come first; `meta.truncated` tells when some were left out.", "300"),
    "types": ("list", "Entity types to keep: " + ", ".join(G.ENTITY_TYPES) + ". Default: all but port and hoster.", "agent,ip,domain,cert"),
    "relations": ("list", "Relation types to keep: " + ", ".join(G.RELATION_TYPES) + ".", "OBSERVED_ON_IP,SERVED_ON_IP"),
    "confidence": ("list", "Qualifications to keep: " + ", ".join(G.CONFIDENCE) + ".", "confirmed,probable"),
    "format": ("json|csv|graphml", "Export format. Default json.", "graphml"),
    "rule": ("list", "Grouping rules to keep: curated, certificate, agents, names, network.", "certificate,agents"),
    "cursor": ("string", "Opaque position returned as `next_cursor` by the previous batch. Send the same filters with it.", "MjU"),
    "batch": ("integer", f"Entities returned by one batch, 1 to {MAX_BATCH}. Default {DEFAULT_BATCH}.", "50"),
    "start": ("string", "Entity where the paths start, as `type:value`.", "ip:198.51.100.4"),
    "end": ("string", "Entity where the paths end, as `type:value`.", "ip:203.0.113.7"),
    "max_hops": ("integer", f"Longest path, in relations, 1 to {MAX_HOPS}. Default {DEFAULT_HOPS}.", "3"),
    "max_paths": ("integer", f"Most paths returned, 1 to {MAX_PATHS}. Default {DEFAULT_PATHS}. Shortest first.", "10"),
    "through": ("list", "Entity types a path may pass through. Default: " + ", ".join(DEFAULT_THROUGH) + ". Agents, ASNs, hosters and ports "
                        "link hosts that have nothing else in common: add them on purpose.", "ip,domain,cert,agent"),
    "exclude_confidence": ("list", "Qualifications a path must not use: " + ", ".join(G.CONFIDENCE) + ".", "correlation,unknown"),
    "at_a": ("date", "First compared day (YYYY-MM-DD).", "2026-11-10"),
    "at_b": ("date", "Second compared day. Default: the most recent day.", "2026-11-24"),
    "window": ("integer", f"Days ending on each compared day in which a relation counts as observed, 1 to {MAX_DIFF_WINDOW}. Default {DIFF_WINDOW}.", "7"),
    "evidence": ("boolean", "1 = full evidence of every relation in a JSON export (queries, observation days). Default: short form.", "1"),
})
SOURCE_NAMES = {"ctiscan": "ONYPHE", "ctiurl": "ONYPHE", "external": "external source", "curated": "offensive.agency"}
GRAPH_FILTERS = ("types", "relations", "confidence", "scope", "from", "to", "agent", "country", "asn", "org")

_cache: dict[str, Any] = {"stamp": None}


def _rid(rtype: str, src: str, dst: str) -> str:
    return "rel_" + hashlib.sha1(f"{rtype}|{src}|{dst}".encode()).hexdigest()[:12]


def _index(s: dict[str, Any]) -> dict[str, Any]:
    """The whole graph in memory: edges, adjacency, first and last day of every entity."""
    stamp = (api._deps["stamp"](), len(s["days"]))
    if _cache["stamp"] == stamp:
        return _cache
    rels = store.relations_all()
    for slug, c in load_clusters().items():  # curated, not observed: read from clusters.yaml
        if c.get("tool") in tools():
            rels.setdefault("VARIANT_OF", {})[G.eid("cluster", slug) + G.SEP + G.eid("agent", c["tool"])] = {
                "first": str(c.get("first_seen") or ""), "last": "", "confidence": "confirmed", "sources": ["curated"], "evidence": {}}
    days: dict[tuple[str, str], list[str]] = defaultdict(list)
    for day, per_tool in sorted(api._seen(s).items()):
        for slug, ips in per_tool.items():
            for ip in ips:
                days[(slug, ip)].append(day)
    by_source = store.days_sources(s["days"])
    edges: list[dict[str, Any]] = []
    by_id: dict[str, int] = {}
    adj: dict[str, list[int]] = defaultdict(list)
    span: dict[str, list[str]] = {}
    interest: Counter[str] = Counter()
    for rtype, recs in rels.items():
        for key, r in recs.items():
            src, dst = key.split(G.SEP, 1)
            e: dict[str, Any] = {"id": _rid(rtype, src, dst), "type": rtype, "source": src, "target": dst, "first": r.get("first") or "", "last": r.get("last") or "",
                 "confidence": r.get("confidence") or "unknown", "sources": r.get("sources") or [], "evidence": r.get("evidence") or {},
                 "seen": r.get("days") or [d for d in dict.fromkeys([r.get("first"), r.get("last")]) if d], "count": int(r.get("count") or 0)}
            if rtype == "OBSERVED_ON_IP":
                seen = days.get((G.value_of(src), G.value_of(dst)))
                if seen:  # the daily sets are the reference for the days an agent was seen on an IP
                    e["days"] = e["seen"] = seen
                    e["count"] = len(seen)
                    e["first"], e["last"] = seen[0], seen[-1]
            e["count"] = max(e["count"], len(e["seen"]))
            i = len(edges)
            edges.append(e)
            by_id[e["id"]] = i
            for n in (src, dst):
                adj[n].append(i)
                sp = span.setdefault(n, ["", ""])
                if e["first"] and (not sp[0] or e["first"] < sp[0]):
                    sp[0] = e["first"]
                if e["last"] > sp[1]:
                    sp[1] = e["last"]
                if rtype not in PLAIN_RELATIONS:
                    interest[n] += 1
    by_name = {d["name"]: d for d in api._domains()}
    search = sorted(((_label(n, edges, adj, by_name).lower(), n) for n in adj), key=lambda x: (SEARCH_ORDER.index(G.kind_of(x[1])), x[0]))
    _cache.update(stamp=stamp, edges=edges, by_id=by_id, adj=adj, span=span, interest=interest, domains=by_name, search=search, groups=None,
                  by_source=by_source, built_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    return _cache


def _label(n: str, edges: list[dict[str, Any]], adj: dict[str, list[int]], by_name: dict[str, Any]) -> str:
    kind, value = G.kind_of(n), G.value_of(n)
    if kind == "agent":
        return str(tools()[value]["name"]) if value in tools() else value
    if kind == "cluster":
        return str(load_clusters().get(value, {}).get("name") or value)
    if kind == "cert":
        cn = next((edges[i]["evidence"].get("cn") for i in adj[n] if edges[i]["evidence"].get("cn")), "")
        return f"{cn} ({value[:8]})" if cn else value[:16]
    if kind == "port":
        return ":" + value
    return value


def _node(n: str, s: dict[str, Any], g: dict[str, Any], full: bool = False) -> dict[str, Any]:
    kind, value = G.kind_of(n), G.value_of(n)
    edges, adj = g["edges"], g["adj"]
    sp = g["span"].get(n, ["", ""])
    props: dict[str, Any] = {}
    links: dict[str, Any] = {"self": "/api/v1/graph/entities/" + quote(n, safe=":"), "graph": "/graph?center=" + quote(n, safe=":")}
    if kind == "ip":
        h = api._idx()["by_ip"].get(value)
        if h:
            props = {"country": h["country"] or None, "asn": h["asn"] or None, "hoster": h["org"] or None, "network_kind": h.get("kind") or "hosting",
                     "agents": h["tools"], "c2": h["c2"], "reverse_dns": h.get("rdns", [])}
            links.update(html=f"/host/{value}", record=f"/api/v1/hosts/{value}")
    elif kind == "agent" and value in tools():
        t, st = tools()[value], s["tools"].get(value, {})
        props = {"summary": t.get("summary"), "category": category(value), "repository": t.get("repo"), "default_port": t.get("default_port"),
                 "hosts_active": st.get("active", 0), "hosts_total": st.get("total", 0)}
        links.update(html=f"/agent/{value}", record=f"/api/v1/agents/{value}")
    elif kind == "domain":
        d = g["domains"].get(value)
        if d:
            props = {"agents": d["tools"], "behind_cdn": bool(d.get("behind_cdn"))}
            links.update(record=f"/api/v1/domains/{value}")
    elif kind == "asn":
        props = {"hoster": next((G.value_of(edges[i]["target"]) for i in adj[n] if edges[i]["type"] == "OPERATED_BY"), None)}
    elif kind == "cert":
        ev: dict[str, Any] = next((edges[i]["evidence"] for i in adj[n] if edges[i]["evidence"]), {})
        props = {"fingerprint_md5": value, "subject_cn": ev.get("cn") or None, "issuer_cn": ev.get("issuer") or None}
    elif kind == "port":
        props = {"port": int(value) if value.isdigit() else value}
    elif kind == "service":
        props = {"class": "C2"}
    elif kind == "cluster":
        c = load_clusters().get(value, {})
        props = {"agent": c.get("tool"), "repository": c.get("repo"), "rule": c.get("match")}
        if full:
            props["summary"] = " ".join(str(c.get("summary") or "").split()) or None
        links.update(html=f"/cluster/{value}", record=f"/api/v1/clusters/{value}")
    out = {"id": n, "type": kind, "label": _label(n, edges, adj, g["domains"]), "first_seen": sp[0] or None, "last_seen": sp[1] or None,
           "active": bool(sp[1] and sp[1] >= s["active_since"]), "relations": len(adj[n]), "properties": props, "links": links}
    if full:
        out["relations_by_type"] = dict(Counter(edges[i]["type"] for i in adj[n]))
        out["description"] = G.ENTITY_TYPES[kind]["description"]
    return out


def _evidence(e: dict[str, Any], full: bool = True) -> list[dict[str, Any]]:
    """What justifies a relation, each item with its source, its day and where to read the record.

    ``full`` adds the replayable queries and the list of days; the sub-graph answers carry the short form.
    """
    ev, rtype = e["evidence"], e["type"]
    src = [SOURCE_LABELS.get(x, x) for x in e["sources"]]
    seen = e["last"] or None
    onyphe = any(x in ("ctiscan", "ctiurl") for x in e["sources"])
    ip = next((G.value_of(n) for n in (e["source"], e["target"]) if G.kind_of(n) == "ip"), None)
    ref = f"/api/v1/hosts/{ip}" if ip else None
    out: list[dict[str, Any]] = []

    def add(kind: str, **details: Any) -> None:
        out.append({"type": kind, "sources": src, "observed_at": seen, "reference": ref,
                    "details": {k: v for k, v in details.items() if v not in (None, "", [], {})}})

    if rtype == "OBSERVED_ON_IP":
        t = tools().get(G.value_of(e["source"]), {})
        for fam in ev.get("families", []):
            queries: list[str] = []
            if onyphe and full:  # the fingerprints are public: an analyst can replay them
                if fam == "onyphe" and t.get("onyphe_product"):
                    queries = [f'{load_sigs()["device_tag"]} component.product:{t["onyphe_product"]}']
                else:
                    queries = [i["query"] for i in t.get("indicators", []) if i["family"] == fam]
            add("fingerprint_family", family=fam, queries=queries, fingerprints=f"/api/v1/agents/{G.value_of(e['source'])}")
        if not ev.get("families"):
            add("fingerprint_match")
        if ev.get("ports"):
            add("ports", ports=ev["ports"])
        if e.get("days"):
            add("days_seen", count=len(e["days"]), days=e["days"] if full else None)
    elif rtype == "SERVED_ON_IP":
        add("name_answered_by_address", agents=ev.get("agents"), precision=ev.get("precision"))
    elif rtype == "PRESENTS_CERT":
        add("certificate_fingerprint", md5=G.value_of(e["target"]), subject_cn=ev.get("cn"), issuer_cn=ev.get("issuer"), ports=ev.get("ports"))
    elif rtype == "EXPOSES_PORT":
        add("agent_port", agents=ev.get("agents"))
    elif rtype == "COHOSTS_C2":
        add("c2_class_on_same_address", ports=ev.get("ports"))
    elif rtype == "IN_CLUSTER":
        add("cluster_rule", rule=load_clusters().get(G.value_of(e["target"]), {}).get("match"))
    elif rtype == "VARIANT_OF":
        out.append({"type": "published_source", "sources": src, "observed_at": None, "reference": f"/api/v1/clusters/{G.value_of(e['source'])}",
                    "details": {"repository": load_clusters().get(G.value_of(e["source"]), {}).get("repo")}})
    else:
        add("scan_metadata")
    return out


def _age(day: str, s: dict[str, Any]) -> int | None:
    try:
        return (date.fromisoformat(s["ref_day"]) - date.fromisoformat(day)).days
    except (TypeError, ValueError):
        return None


def _freshness(e: dict[str, Any], s: dict[str, Any]) -> dict[str, Any]:
    """How recent the last observation is, against the day of the data (not the day of the request)."""
    if e["type"] == "VARIANT_OF":
        return {"status": "not_dated", "label": "curated, not an observation", "age_days": None}
    age = _age(e["last"], s)
    if age is None:
        return {"status": "unknown", "label": "last observation unknown", "age_days": None}
    if e["last"] >= s["active_since"]:
        return {"status": "current", "label": "observed in the last 7 days", "age_days": age}
    if age <= 30:
        return {"status": "recent", "label": f"not observed for {age} days", "age_days": age}
    return {"status": "old", "label": f"not observed for {age} days", "age_days": age}


def _explain(e: dict[str, Any], g: dict[str, Any]) -> str:
    """One sentence an analyst can read, built from the record only."""
    src, dst = (_label(n, g["edges"], g["adj"], g["domains"]) for n in (e["source"], e["target"]))
    ev, n = e["evidence"], e["count"]
    days = f"on {n} day{'s' if n != 1 else ''}" if n else "on an unknown number of days"
    span = f"between {e['first'] or 'an unknown day'} and {e['last'] or 'an unknown day'}"
    if e["type"] == "OBSERVED_ON_IP":
        fam = ev.get("families") or []
        how = f"{len(fam)} fingerprint famil{'ies' if len(fam) != 1 else 'y'} ({', '.join(fam)})" if fam else "a fingerprint"
        return f"{how.capitalize()} of {src} matched a service of {dst} {days}, {span}."
    if e["type"] == "SERVED_ON_IP":
        return f"A scan that reached an agent under the name {src} was answered by {dst} {days}, {span}."
    if e["type"] == "IN_ASN":
        return f"The scans recorded {dst} as the autonomous system of {src}, {span}."
    if e["type"] == "OPERATED_BY":
        return f"The scans recorded {dst} as the organisation of {src}."
    if e["type"] == "PRESENTS_CERT":
        return f"A service of {src} presented the certificate {dst} {days}, {span}."
    if e["type"] == "EXPOSES_PORT":
        return f"An agent answered on port {G.value_of(e['target'])} of {src} {days}, {span}."
    if e["type"] == "COHOSTS_C2":
        return f"A service classed as command and control ({dst}) was seen on {src}, the address of an agent, {span}."
    if e["type"] == "IN_CLUSTER":
        return f"A service of {src} matches the rule of the curated cluster {dst}."
    return f"The cluster {src} groups hosts running a modified build of {dst}, as read in its published source."


METHODS = {
    "OBSERVED_ON_IP": "Fingerprint match on scan data: two independent families make it confirmed, one makes it probable.",
    "SERVED_ON_IP": "Host name and answering address of the same scan document that matched an agent fingerprint.",
    "IN_ASN": "Network metadata of the scan documents of the address.", "OPERATED_BY": "Network metadata of the scan documents.",
    "PRESENTS_CERT": "Certificate fingerprint (MD5) of the services seen on the address.",
    "EXPOSES_PORT": "Port of the scan documents that matched an agent fingerprint.",
    "COHOSTS_C2": "Scan documents of the address classed as command and control by the data provider.",
    "IN_CLUSTER": "Curated rule of clusters.yaml (page title, certificate name or icon) applied to the services of the address.",
    "VARIANT_OF": "Curated: read from the published source of the variant.",
}


def _factors(e: dict[str, Any], s: dict[str, Any]) -> dict[str, Any]:
    """What the data says about the strength of a relation. Facts only: no aggregate score.

    The sources are not calibrated and the observations are daily presences, so a single number
    would look like a probability it is not. ``confidence_score`` therefore stays null.
    """
    providers = sorted({SOURCE_NAMES.get(x, x) for x in e["sources"]})
    fam = e["evidence"].get("families") or []
    fresh = _freshness(e, s)
    return {
        "independent_sources": {"value": len(providers), "detail": providers,
                                "note": "ONYPHE ctiscan and ctiurl are one provider and count once."},
        "independent_fingerprint_families": {"value": len(fam), "detail": fam} if e["type"] == "OBSERVED_ON_IP" else None,
        "observation_days": {"value": e["count"] or None, "note": "Days on which a collection recorded the relation; the same day counts once."},
        "recency": {"value": fresh["age_days"], "detail": fresh["label"]},
        "directness": {"value": "curated" if e["type"] == "VARIANT_OF" else "correlation" if e["confidence"] == "correlation" else "direct observation"},
        "time_consistency": {"value": bool(e["first"] and e["last"] and e["first"] <= e["last"]) if (e["first"] or e["last"]) else None},
    }


def _observations(e: dict[str, Any], g: dict[str, Any]) -> list[dict[str, Any]]:
    """One observation per day the relation was recorded, most recent first."""
    ip = next((G.value_of(n) for n in (e["source"], e["target"]) if G.kind_of(n) == "ip"), None)
    labels = [SOURCE_LABELS.get(x, x) for x in e["sources"]]
    out = []
    for day in sorted(e["seen"], reverse=True)[:MAX_OBSERVATIONS]:
        names = labels
        if e["type"] == "OBSERVED_ON_IP" and ip and day in g["by_source"]:
            onyphe, ext = g["by_source"][day]
            seen_by = (["ONYPHE"] if ip in onyphe else []) + (["external source"] if ip in ext else [])
            names = seen_by or labels  # which source saw the address that day, when the daily sets say it
        out.append({"id": "obs_" + hashlib.sha1(f"{e['id']}|{day}".encode()).hexdigest()[:12], "evidence_type": "daily_observation",
                    "source_name": names, "source_record_id": None, "observed_at": day, "collected_at": None,
                    "summary": f"Recorded on {day} (UTC day of the scan).", "reference": f"/api/v1/hosts/{ip}" if ip else None})
    return out


def _edge(e: dict[str, Any], s: dict[str, Any], evidence: bool = True, full: bool = True, g: dict[str, Any] | None = None) -> dict[str, Any]:
    out = {"id": e["id"], "source": e["source"], "target": e["target"], "type": e["type"], "label": G.RELATION_TYPES[e["type"]]["label"],
           "confidence": e["confidence"], "first_seen": e["first"] or None, "last_seen": e["last"] or None,
           "active": bool(e["last"] and e["last"] >= s["active_since"]) or e["type"] == "VARIANT_OF",
           "observation_count": e["count"] or None, "freshness": _freshness(e, s),
           "sources": [SOURCE_LABELS.get(x, x) for x in e["sources"]]}
    if evidence:
        out["evidence"] = _evidence(e, full)
        out["links"] = {"self": "/api/v1/graph/relationships/" + e["id"],
                        "evidence": "/api/v1/graph/relationships/" + e["id"]}
    if g is not None:  # the full record of one relation
        rel = G.RELATION_TYPES[e["type"]]
        out.update(explanation=_explain(e, g), method=METHODS[e["type"]], meaning=rel["meaning"], caveat=rel["caveat"],
                   proves_common_ownership=False, confidence_meaning=G.CONFIDENCE.get(e["confidence"]),
                   confidence_score=None, confidence_model_version=None,
                   confidence_note="No aggregate score: the sources are not calibrated. The factors below are facts read from the records.",
                   confidence_factors={k: v for k, v in _factors(e, s).items() if v is not None},
                   observations=_observations(e, g), observations_listed=min(len(e["seen"]), MAX_OBSERVATIONS),
                   observations_note=None if e["count"] <= len(e["seen"]) else
                   f"{e['count']} days recorded, the {len(e['seen'])} most recent are listed.",
                   time_precision="day, UTC")
        if e["type"] != "OBSERVED_ON_IP" and e["count"] <= 2:
            out["observations_note"] = "Recorded before the days were kept one by one: only the first and the last day are known."
    return out


# ── filters ──────────────────────────────────────────────────────────────
def _filters(s: dict[str, Any], default_types: tuple[str, ...] = DEFAULT_TYPES) -> tuple[Callable[[dict[str, Any]], bool], Callable[[str], bool], dict[str, Any]]:
    """Predicates built from the query string: one on relations, one on entities."""
    types = api._list("types") or list(default_types)
    api._known("types", types, G.ENTITY_TYPES)
    rels = api._list("relations")
    api._known("relations", rels, G.RELATION_TYPES)
    conf = api._list("confidence")
    api._known("confidence", conf, G.CONFIDENCE)
    scope = api._choice("scope", ("active", "all"), "all")
    start, end = api._day("from"), api._day("to")
    if start and end and start > end:
        raise ApiError(400, "bad_parameter", "from is after to")
    agents = api._list("agent")
    api._known("agent", agents, tools())
    countries = {c.upper() for c in api._list("country")}
    asns = {api._asn(a) for a in api._list("asn")}
    org = request.args.get("org", "").strip().lower()
    since = s["active_since"]
    by_ip = api._idx()["by_ip"] if (agents or countries or asns or org) else {}
    tset, rset, cset = set(types), set(rels), set(conf)

    def keep_edge(e: dict[str, Any]) -> bool:
        if rset and e["type"] not in rset:
            return False
        if cset and e["confidence"] not in cset:
            return False
        if e["type"] == "VARIANT_OF":
            return True  # curated and timeless
        if scope == "active" and e["last"] < since:
            return False
        if start or end:
            if e.get("days"):
                return any((not start or d >= start) and (not end or d <= end) for d in e["days"])
            if not e["last"]:
                return False  # undated: cannot be placed in a period
            if start and e["last"] < start or end and (e["first"] or e["last"]) > end:
                return False
        return True

    def keep_node(n: str) -> bool:
        kind = G.kind_of(n)
        if kind not in tset:
            return False
        if kind == "ip" and by_ip:
            h = by_ip.get(G.value_of(n))
            if not h:
                return False
            if agents and not any(a in h["tools"] for a in agents):
                return False
            if countries and h["country"] not in countries:
                return False
            if asns and (h["asn"] or "").upper() not in asns:
                return False
            if org and org not in (h["org"] or "").lower():
                return False
        return True

    applied = {"types": types, "relations": rels or None, "confidence": conf or None, "scope": scope, "from": start, "to": end}
    return keep_edge, keep_node, applied


def _entity(eid: str, g: dict[str, Any]) -> str:
    eid = eid.strip()
    kind = G.kind_of(eid).lower()
    eid = kind + eid[len(kind):]
    if kind not in G.ENTITY_TYPES or ":" not in eid:
        raise ApiError(400, "bad_parameter", f"{eid!r} is not an entity identifier. Expected type:value with type in {', '.join(G.ENTITY_TYPES)}.")
    if kind in ("domain", "agent", "cluster", "cert"):
        eid = kind + ":" + G.value_of(eid).lower().rstrip(".")
    elif kind == "asn":
        eid = "asn:" + api._asn(G.value_of(eid))
    if eid not in g["adj"]:
        raise ApiError(404, "not_found", f"{eid} has no relation in the graph. Try /api/v1/graph/search?q=")
    return eid


def _subgraph(g: dict[str, Any], center: str | None, depth: int, limit: int,
              keep_edge: Callable[[dict[str, Any]], bool], keep_node: Callable[[str], bool]) -> tuple[list[str], list[dict[str, Any]], bool]:
    """Nodes and relations of a bounded sub-graph. Returns (nodes, edges, truncated)."""
    edges, adj, interest, span = g["edges"], g["adj"], g["interest"], g["span"]

    def rank(n: str) -> tuple[int, str, str]:
        return (-interest[n], "~" if not span.get(n, ["", ""])[1] else "".join(chr(255 - ord(c)) for c in span[n][1]), n)

    def other(e: dict[str, Any], n: str) -> str:
        return e["target"] if e["source"] == n else e["source"]

    def lone_cert(n: str) -> bool:
        """A certificate seen on one address links nothing: it stays on the page of the address."""
        return G.kind_of(n) == "cert" and len(adj[n]) < 2

    chosen: dict[str, None] = {}
    truncated = False
    if center:
        chosen[center] = None
        frontier = [center]
        for hop in range(depth):
            cand: set[str] = set()
            for n in frontier:
                if n != center and G.kind_of(n) in G.HUB_TYPES:
                    continue
                for i in adj[n]:
                    o = other(edges[i], n)
                    if o not in chosen and keep_edge(edges[i]) and keep_node(o) and not lone_cert(o):
                        cand.add(o)
            room = limit - len(chosen)
            picked = sorted(cand, key=rank)
            if len(picked) > room:
                picked, truncated = picked[:max(room, 0)], True
            chosen.update(dict.fromkeys(picked))
            frontier = picked
            if not frontier:
                break
    else:
        seeds = [n for n in adj if G.kind_of(n) == "agent" and keep_node(n)]
        chosen.update(dict.fromkeys(sorted(seeds)))
        multi = []
        for n in adj:
            if G.kind_of(n) != "ip" or not keep_node(n):
                continue
            if sum(1 for i in adj[n] if edges[i]["type"] == "OBSERVED_ON_IP" and keep_edge(edges[i])) >= 2:
                multi.append(n)
        multi.sort(key=rank)
        room = limit - len(chosen)
        if len(multi) > room:
            multi, truncated = multi[:max(room, 0)], True
        chosen.update(dict.fromkeys(multi))
        for n in list(chosen):  # what else those shared hosts show, one hop, hubs left as leaves
            if G.kind_of(n) != "ip":
                continue
            for i in adj[n]:
                o = other(edges[i], n)
                if o not in chosen and edges[i]["type"] not in PLAIN_RELATIONS and keep_edge(edges[i]) and keep_node(o) and not lone_cert(o):
                    if len(chosen) >= limit:
                        truncated = True
                        break
                    chosen[o] = None
    idx = sorted({i for n in chosen for i in adj[n] if keep_edge(edges[i]) and edges[i]["source"] in chosen and edges[i]["target"] in chosen})
    return list(chosen), [edges[i] for i in idx], truncated


def _cut(s: dict[str, Any], g: dict[str, Any], max_nodes: int) -> tuple[dict[str, Any], dict[str, Any]]:
    keep_edge, keep_node, applied = _filters(s)
    center = _entity(request.args["center"], g) if request.args.get("center") else None
    depth = api._int("depth", 1, 1, MAX_DEPTH)
    limit = api._int("nodes", DEFAULT_NODES, 10, max_nodes)
    nodes, edges, truncated = _subgraph(g, center, depth, limit, keep_edge, keep_node)
    shown: Counter[str] = Counter()
    for e in edges:
        shown[e["source"]] += 1
        shown[e["target"]] += 1
    out_nodes = []
    for n in nodes:
        row = _node(n, s, g)
        # relations that pass the filters but whose other end is not in this cut
        total = sum(1 for i in g["adj"][n] if keep_edge(g["edges"][i]) and keep_node(g["edges"][i]["target"] if g["edges"][i]["source"] == n else g["edges"][i]["source"]))
        row["available"], row["shown"], row["hidden"] = total, shown[n], max(total - shown[n], 0)
        out_nodes.append(row)
    full = bool(api._bool("evidence")) if "evidence" in request.args else False
    data = {"center": center, "nodes": out_nodes, "edges": [_edge(e, s, full=full) for e in edges]}
    hidden = sum(r["hidden"] for r in out_nodes)
    meta = {**_stamp(g), "depth": depth, "nodes": len(out_nodes), "edges": len(edges), "node_limit": limit, "truncated": truncated,
            "complete": not truncated and not hidden,
            "counts": {"entities_returned": len(out_nodes), "relationships_returned": len(edges),
                       # every relation of the returned entities that passes the filters, counted once
                       "relationships_available": _available(g, nodes, keep_edge, keep_node), "truncated": truncated},
            "filters": applied, "query": request.args.to_dict(),
            "note": "A relation is an observation, not an attribution. See /api/v1/graph/types for the meaning and the limits of each type."}
    return data, meta


def _stamp(g: dict[str, Any]) -> dict[str, Any]:
    """Header of every graph answer: schema, moment of generation, moment the data was read."""
    return {"schema_version": SCHEMA_VERSION, "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "data_read_at": g["built_at"], "time_precision": "day, UTC"}


def _other(e: dict[str, Any], n: str) -> str:
    return e["target"] if e["source"] == n else e["source"]


def _available(g: dict[str, Any], nodes: list[str], keep_edge: Callable[[dict[str, Any]], bool], keep_node: Callable[[str], bool]) -> int:
    seen: set[int] = set()
    for n in nodes:
        for i in g["adj"][n]:
            if i not in seen and keep_edge(g["edges"][i]) and keep_node(_other(g["edges"][i], n)):
                seen.add(i)
    return len(seen)


# ── endpoints ────────────────────────────────────────────────────────────
@route("/graph", "Sub-graph of entities and relations around one entity, or the agents and their shared hosts.", "Graph",
       ("center", "depth", "nodes") + GRAPH_FILTERS, example="/api/v1/graph?center=agent:artex&depth=1&nodes=100",
       description="Every relation carries its type, its qualification, its first and last day, its sources and its evidence. "
                   "On a node, `available` counts its relations that pass the filters, `shown` those in this answer and `hidden` the rest: "
                   "load them by batches with /graph/entities/{id}/neighbors. `meta.complete` is true only when nothing was left out. "
                   "A certificate appears only when two addresses or more present it. The evidence is given in short form; "
                   "/graph/relationships/{id} gives the full record of one relation.")
def api_graph() -> Response:
    s = api._summary()
    data, meta = _cut(s, _index(s), MAX_NODES)
    return envelope(s, data, **meta)


@route("/graph/types", "Taxonomy of the graph: entity types, relation types with their meaning and limits, qualification levels.", "Graph")
def api_graph_types() -> Response:
    s = api._summary()
    g = _index(s)
    count_e, count_r = Counter(G.kind_of(n) for n in g["adj"]), Counter(e["type"] for e in g["edges"])
    return envelope(s, {
        "entities": [{"type": k, **v, "count": count_e.get(k, 0)} for k, v in G.ENTITY_TYPES.items()],
        "relations": [{"type": k, **v, "count": count_r.get(k, 0)} for k, v in G.RELATION_TYPES.items()],
        "confidence": [{"level": k, "meaning": v} for k, v in G.CONFIDENCE.items()],
        "not_walked_through": sorted(G.HUB_TYPES),
    }, relations_since=store.meta().get("relations_since"))


@route("/graph/search", "Find an entity by a part of its name, address or identifier.", "Graph", ("q", "types", "limit"),
       example="/api/v1/graph/search?q=artex")
def api_graph_search() -> Response:
    s = api._summary()
    g = _index(s)
    q = request.args.get("q", "").strip().lower()
    if len(q) < 2:
        raise ApiError(400, "bad_parameter", "q: at least two characters")
    types = api._list("types")
    api._known("types", types, G.ENTITY_TYPES)
    limit = api._int("limit", 25, 1, 200)
    hits = [(0 if label == q or G.value_of(n).lower() == q else 1 if label.startswith(q) or G.value_of(n).lower().startswith(q) else 2, n)
            for label, n in g["search"] if (q in label or q in n.lower()) and (not types or G.kind_of(n) in types)]
    hits.sort(key=lambda x: x[0])  # stable: keeps the type and name order inside each rank
    return envelope(s, [_node(n, s, g) for _, n in hits[:limit]], total=len(hits), count=min(len(hits), limit))


@route("/graph/entities/<path:eid>/relations", "Relations of one entity, most recent first.", "Graph",
       ("relations", "confidence", "scope", "from", "to", "types", "limit", "offset"), example="/api/v1/graph/entities/ip:49.51.141.166/relations")
def api_graph_relations(eid: str) -> Response:
    s = api._summary()
    g = _index(s)
    n = _entity(eid, g)
    keep_edge, keep_node, _ = _filters(s, tuple(G.ENTITY_TYPES))
    rows = [e for e in (g["edges"][i] for i in g["adj"][n]) if keep_edge(e) and keep_node(e["target"] if e["source"] == n else e["source"])]
    rows.sort(key=lambda e: (e["last"], e["id"]), reverse=True)

    def out(e: dict[str, Any]) -> dict[str, Any]:
        o = e["target"] if e["source"] == n else e["source"]
        return {**_edge(e, s), "entity": _node(o, s, g)}
    return paged(s, rows, out)


@route("/graph/entities/<path:eid>/history", "History of one entity: when each relation appeared and when it was last observed.", "Graph",
       ("relations", "limit", "offset"), example="/api/v1/graph/entities/domain:artex.h1xx.net/history",
       description="`data` lists the relations, oldest first, with the days an agent was seen on an IP. `meta.events` counts per day the relations "
                   "that appeared and those observed for the last time. A relation that is no longer observed stays in the history.")
def api_graph_history(eid: str) -> Response:
    s = api._summary()
    g = _index(s)
    n = _entity(eid, g)
    rels = api._list("relations")
    api._known("relations", rels, G.RELATION_TYPES)
    rows = [e for e in (g["edges"][i] for i in g["adj"][n]) if not rels or e["type"] in rels]
    rows.sort(key=lambda e: (e["first"] or "9999", e["id"]))
    events: dict[str, dict[str, int]] = {}
    for e in rows:
        if e["first"]:
            events.setdefault(e["first"], {"appeared": 0, "last_observed": 0})["appeared"] += 1
        if e["last"] and e["last"] < s["active_since"]:
            events.setdefault(e["last"], {"appeared": 0, "last_observed": 0})["last_observed"] += 1

    def out(e: dict[str, Any]) -> dict[str, Any]:
        o = e["target"] if e["source"] == n else e["source"]
        return {**_edge(e, s, evidence=False), "entity": {"id": o, "type": G.kind_of(o), "label": _label(o, g["edges"], g["adj"], g["domains"])},
                "days": e.get("days"), "status": "observed in the active window" if _edge(e, s, False)["active"] else "historical"}
    resp = paged(s, rows, out)
    body = resp.get_json()
    body["meta"].update(entity=_node(n, s, g), undated=sum(1 for e in rows if not e["first"]),
                        events=[{"day": d, **v} for d, v in sorted(events.items())])
    resp.set_data(api.json.dumps(body))
    return resp


@route("/graph/entities/<path:eid>", "One entity: properties, first and last observation, relations per type.", "Graph",
       example="/api/v1/graph/entities/agent:artex")
def api_graph_entity(eid: str) -> Response:
    s = api._summary()
    g = _index(s)
    n = _entity(eid, g)
    out = _node(n, s, g, full=True)
    neighbours: dict[str, list[str]] = defaultdict(list)
    for i in g["adj"][n]:
        e = g["edges"][i]
        o = e["target"] if e["source"] == n else e["source"]
        neighbours[G.kind_of(o)].append(o)
    out["related"] = {k: {"count": len(v), "sample": [_label(o, g["edges"], g["adj"], g["domains"]) for o in sorted(v)[:20]]} for k, v in sorted(neighbours.items())}
    out["links"].update(relations=out["links"]["self"] + "/relations", history=out["links"]["self"] + "/history")
    return envelope(s, out)


@route("/graph/relationships/<rid>", "One relation: explanation, method, qualification, limits, factors and every observation behind it.", "Graph",
       example="/api/v1/graph/relationships/rel_0123456789ab",
       description="`observations` lists one item per day the relation was recorded, each with its own identifier, its source and a link to the "
                   "record. `evidence` gives the rule that produced the relation, with the replayable queries. `confidence_score` is null on purpose: "
                   "`confidence_factors` gives the facts instead. `proves_common_ownership` is always false.")
def api_graph_relationship(rid: str) -> Response:
    s = api._summary()
    g = _index(s)
    i = g["by_id"].get(rid)
    if i is None:
        raise ApiError(404, "not_found", f"{rid} is not a relation of the graph. Relation identifiers are returned by /api/v1/graph.")
    e = g["edges"][i]
    out = _edge(e, s, g=g)
    out["entities"] = {"source": _node(e["source"], s, g), "target": _node(e["target"], s, g)}
    if not out["observations"]:
        out["evidence_note"] = ("No dated observation is recorded for this relation." if out["evidence"] else
                                "No evidence is recorded for this relation.")
    return envelope(s, out, **_stamp(g))


def _cursor(value: str | None) -> int:
    if not value:
        return 0
    try:
        n = int(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode())
    except (ValueError, UnicodeDecodeError):
        raise ApiError(400, "bad_parameter", "cursor: not a cursor returned by this endpoint") from None
    if n < 0:
        raise ApiError(400, "bad_parameter", "cursor: not a cursor returned by this endpoint")
    return n


@route("/graph/entities/<path:eid>/neighbors", "One batch of the entities related to an entity, with the relations that link them.", "Graph",
       ("batch", "cursor", "relations", "types", "confidence", "scope", "from", "to", "agent", "country", "asn", "org"),
       example="/api/v1/graph/entities/agent:pentagi/neighbors?batch=50&types=ip",
       description="Expansion on demand. The most connected and most recent entities come first, in a stable order. `meta.total` is the exact number "
                   "of related entities that pass the filters, `meta.remaining` what is left after this batch, `meta.next_cursor` the position of the "
                   "next one (null at the end). Every entity type is returned unless `types` narrows it.")
def api_graph_neighbors(eid: str) -> Response:
    s = api._summary()
    g = _index(s)
    n = _entity(eid, g)
    keep_edge, keep_node, applied = _filters(s, tuple(G.ENTITY_TYPES))
    batch, start = api._int("batch", DEFAULT_BATCH, 1, MAX_BATCH), _cursor(request.args.get("cursor"))
    edges, interest, span = g["edges"], g["interest"], g["span"]
    links: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for i in g["adj"][n]:
        o = _other(edges[i], n)
        if keep_edge(edges[i]) and keep_node(o):
            links[o].append(edges[i])
    order = sorted(links, key=lambda o: (-interest[o], "".join(chr(255 - ord(c)) for c in span.get(o, ["", ""])[1]) or "~", o))
    page = order[start:start + batch]
    end = start + len(page)
    rels = [e for o in page for e in links[o]]
    nodes = []
    for o in page:
        row = _node(o, s, g)
        row["available"] = sum(1 for i in g["adj"][o] if keep_edge(edges[i]) and keep_node(_other(edges[i], o)))
        nodes.append(row)
    nxt = base64.urlsafe_b64encode(str(end).encode()).decode().rstrip("=") if end < len(order) else None
    return envelope(s, {"entity": n, "nodes": nodes, "edges": [_edge(e, s, full=False) for e in rels]},
                    **_stamp(g), total=len(order), returned=len(page), offset=start, remaining=len(order) - end, next_cursor=nxt,
                    partial=nxt is not None, relationships_returned=len(rels), filters=applied)


def _paths(g: dict[str, Any], src: str, dst: str, max_hops: int, max_paths: int, usable: Callable[[int, str], bool]
           ) -> tuple[list[list[tuple[int, str]]], bool, bool]:
    """Simple paths from ``src`` to ``dst``, shortest first.

    Returns (paths, partial, limit_reached). A path is a list of (edge index, next node).
    ``usable(edge, node)`` tells whether an edge may be taken to reach a node. The search is bounded
    by a time budget and a step count: when either runs out, what was found is returned and
    ``partial`` is true.
    """
    edges, adj = g["edges"], g["adj"]
    deadline = time.monotonic() + PATH_BUDGET_SECONDS
    state = {"steps": 0, "out": False}

    def spent() -> bool:
        state["steps"] += 1
        if state["steps"] > PATH_MAX_STEPS or (state["steps"] % 1024 == 0 and time.monotonic() > deadline):
            state["out"] = True
        return bool(state["out"])

    # distance of every node to the target, walked backwards: prunes the branches that cannot arrive in time
    dist = {dst: 0}
    frontier = [dst]
    for d in range(1, max_hops + 1):
        nxt = []
        for n in frontier:
            for i in adj[n]:
                if spent():
                    break
                o = _other(edges[i], n)
                # walking backwards, n is the node the edge leads to
                if o not in dist and usable(i, n) and (o == src or usable(i, o)):
                    dist[o] = d
                    nxt.append(o)
        frontier = nxt
        if not frontier or state["out"]:
            break
    found: list[list[tuple[int, str]]] = []
    if src not in dist:
        return found, bool(state["out"]), False

    def walk(n: str, left: int, path: list[tuple[int, str]], seen: set[str]) -> bool:
        """Depth-first, exact length. Returns False when the search must stop."""
        if n == dst:
            if left == 0:
                found.append(list(path))
            return len(found) < max_paths
        for i in adj[n]:
            if spent():
                return False
            o = _other(edges[i], n)
            if o in seen or dist.get(o, max_hops + 1) > left - 1 or not usable(i, o):
                continue
            seen.add(o)
            path.append((i, o))
            go_on = walk(o, left - 1, path, seen)
            path.pop()
            seen.discard(o)
            if not go_on:
                return False
        return True

    for length in range(dist[src], max_hops + 1):
        if not walk(src, length, [], {src}):
            break
    return found, bool(state["out"]), len(found) >= max_paths


@route("/graph/paths", "Paths of observed relations between two entities, shortest first.", "Graph",
       ("start", "end", "max_hops", "max_paths", "through", "relations", "confidence", "exclude_confidence", "scope", "from", "to"),
       example="/api/v1/graph/paths?start=agent:artex&end=agent:pentagi&max_hops=2&through=ip",
       description="A path is a chain of observed relations. It is never a proof that its two ends belong together: every step keeps its own "
                   "qualification, its limits and its evidence. By default a path does not pass through an agent, an ASN, a hoster or a port, "
                   "which link thousands of unrelated hosts: add them with `through`. The search is bounded in time; `meta.partial` tells when "
                   "it stopped before exploring everything, and an empty list then does not mean that no path exists.")
def api_graph_paths() -> Response:
    s = api._summary()
    g = _index(s)
    if not request.args.get("start") or not request.args.get("end"):
        raise ApiError(400, "bad_parameter", "start and end are required, each as type:value")
    src, dst = _entity(request.args["start"], g), _entity(request.args["end"], g)
    if src == dst:
        raise ApiError(400, "bad_parameter", "start and end are the same entity")
    max_hops, max_paths = api._int("max_hops", DEFAULT_HOPS, 1, MAX_HOPS), api._int("max_paths", DEFAULT_PATHS, 1, MAX_PATHS)
    through = api._list("through") or list(DEFAULT_THROUGH)
    api._known("through", through, G.ENTITY_TYPES)
    excluded = api._list("exclude_confidence")
    api._known("exclude_confidence", excluded, G.CONFIDENCE)
    keep_edge, _, applied = _filters(s, tuple(G.ENTITY_TYPES))
    edges, tset, xset = g["edges"], set(through), set(excluded)

    def usable(i: int, node: str) -> bool:
        e = edges[i]
        return e["confidence"] not in xset and keep_edge(e) and (node == dst or G.kind_of(node) in tset)

    started = time.monotonic()
    paths, partial, reached_limit = _paths(g, src, dst, max_hops, max_paths, usable)
    out = []
    for path in paths:
        rels, chain, at = [], [src], src
        for i, o in path:
            e = edges[i]
            rels.append({**_edge(e, s, full=False), "from": at, "to": o, "explanation": _explain(e, g),
                         "caveat": G.RELATION_TYPES[e["type"]]["caveat"]})
            chain.append(o)
            at = o
        firsts, lasts = [r["first_seen"] for r in rels if r["first_seen"]], [r["last_seen"] for r in rels if r["last_seen"]]
        weakest = next((c for c in ("unknown", "correlation", "probable", "confirmed") if any(r["confidence"] == c for r in rels)), "unknown")
        out.append({"hops": len(rels), "entities": [_node(n, s, g) for n in chain], "relationships": rels,
                    "weakest_qualification": weakest, "contains_correlation": any(r["confidence"] in ("correlation", "unknown") for r in rels),
                    "all_active": all(r["active"] for r in rels),
                    # the days on which every step had already been seen and none had yet been lost sight of; null when they never overlap
                    "common_period": ({"from": max(firsts), "to": min(lasts)} if len(firsts) == len(rels) == len(lasts) and max(firsts) <= min(lasts) else None),
                    "interpretation": "A chain of observed relations. It does not show that its two ends share an operator."})
    return envelope(s, out, **_stamp(g), start=src, end=dst, max_hops=max_hops, max_paths=max_paths, through=through,
                    exclude_confidence=excluded or None, filters=applied, found=len(out),
                    partial=partial, more_may_exist=reached_limit or partial, search_ms=round((time.monotonic() - started) * 1000),
                    note=("No path within these limits." if not out and not partial else
                          "The search stopped before exploring everything: no path found does not mean none exists." if not out else None))


def _window(day: str, width: int) -> tuple[str, str]:
    return (date.fromisoformat(day) - timedelta(days=width - 1)).isoformat(), day


def _seen_in(e: dict[str, Any], start: str, end: str) -> bool:
    """Was this relation observed between two days? Exact for an agent on an IP, by interval otherwise."""
    if e["type"] == "VARIANT_OF":
        return True
    if e.get("days"):
        return any(start <= d <= end for d in e["days"])
    if any(start <= d <= end for d in e["seen"]):
        return True
    return bool(e["first"] and e["last"] and e["first"] <= end and e["last"] >= start)


@route("/graph/diff", "The same sub-graph at two dates: relations observed at both, appeared, or not observed at the second.", "Graph",
       ("center", "depth", "nodes", "at_a", "at_b", "window", "types", "relations", "confidence", "agent", "country", "asn", "org"),
       example="/api/v1/graph/diff?center=agent:pentagi&at_a=2026-11-10&at_b=2026-11-24",
       description="A relation counts at a date when it was observed during the `window` days ending on it (7 by default: an address is scanned "
                   "about once a week). Status of a relation or an entity: `both`, `appeared` (at B, not at A), `not_observed` (at A, not at B). "
                   "`not_observed` means that no scan recorded it in the window: it does not mean removed. `meta.before_history` is true when the first window starts before the first collection of the tracker: what looks appeared may only be older than the history. For an agent on an IP the days are "
                   "exact; other relations only know the days of their collections, and `time_basis` says which applies.")
def api_graph_diff() -> Response:
    s = api._summary()
    g = _index(s)
    days = s["days"]
    at_b = api._day("at_b") or days[-1]
    at_a = api._day("at_a")
    if not at_a:
        raise ApiError(400, "bad_parameter", "at_a is required (YYYY-MM-DD)")
    if at_a >= at_b:
        raise ApiError(400, "bad_parameter", "at_a must be before at_b")
    width = api._int("window", DIFF_WINDOW, 1, MAX_DIFF_WINDOW)
    wa, wb = _window(at_a, width), _window(at_b, width)
    keep_edge, keep_node, applied = _filters(s)
    center = _entity(request.args["center"], g) if request.args.get("center") else None
    depth, limit = api._int("depth", 1, 1, MAX_DEPTH), api._int("nodes", DEFAULT_NODES, 10, MAX_NODES)

    def either(e: dict[str, Any]) -> bool:
        return keep_edge(e) and (_seen_in(e, *wa) or _seen_in(e, *wb))

    nodes, edges, truncated = _subgraph(g, center, depth, limit, either, keep_node)
    out_edges, at_node = [], {n: [False, False] for n in nodes}
    counts: Counter[str] = Counter()
    for e in edges:
        a, b = _seen_in(e, *wa), _seen_in(e, *wb)
        status = "both" if a and b else "appeared" if b else "not_observed"
        if e["type"] != "VARIANT_OF":  # curated links are timeless: they do not date an entity
            for n in (e["source"], e["target"]):
                at_node[n][0] |= a
                at_node[n][1] |= b
        counts["relationships_" + status] += 1
        out_edges.append({**_edge(e, s, full=False), "status": status,
                          "time_basis": "exact days" if e.get("days") else "curated" if e["type"] == "VARIANT_OF" else "collection days and first-to-last interval"})
    out_nodes = []
    for n in nodes:
        a, b = at_node[n]
        row = _node(n, s, g)
        row["status"] = "both" if (a and b) or (not a and not b) else "appeared" if b else "not_observed"
        if n != center or a or b:
            counts["entities_" + row["status"]] += 1
        out_nodes.append(row)
    return envelope(s, {"center": center, "nodes": out_nodes, "edges": out_edges}, **_stamp(g),
                    at_a=at_a, at_b=at_b, window_days=width, window_a={"from": wa[0], "to": wa[1]}, window_b={"from": wb[0], "to": wb[1]},
                    history_starts=days[0], before_history=wa[0] < days[0],
                    counts={k: counts.get(k, 0) for k in ("relationships_both", "relationships_appeared", "relationships_not_observed",
                                                          "entities_both", "entities_appeared", "entities_not_observed")},
                    truncated=truncated, node_limit=limit, depth=depth, filters={**applied, "from": None, "to": None},
                    statuses={"both": "observed in both windows", "appeared": "observed in the second window, not in the first",
                              "not_observed": "observed in the first window, not in the second; not a proof of removal"},
                    metadata_changes=None, metadata_changes_note="The store keeps the current network metadata of an address only: its past values cannot be compared.")


def _groups(s: dict[str, Any], g: dict[str, Any]) -> list[dict[str, Any]]:
    """Analytical groupings. Each one states its rule: none is an attribution."""
    if g["groups"] is not None:
        return g["groups"]
    edges, adj = g["edges"], g["adj"]
    out: list[dict[str, Any]] = []

    def span_of(idx: list[int]) -> tuple[str | None, str | None]:
        firsts, lasts = [edges[i]["first"] for i in idx if edges[i]["first"]], [edges[i]["last"] for i in idx if edges[i]["last"]]
        return (min(firsts) if firsts else None, max(lasts) if lasts else None)

    def add(gid: str, rule: str, label: str, description: str, criteria: Any, members: list[str], idx: list[int], center: str | None,
            link: str | None = None) -> None:
        first, last = span_of(idx)
        kinds = Counter(G.kind_of(m) for m in members)
        out.append({"id": gid, "rule": rule, "label": label, "description": description, "criteria": criteria, "confidence": "correlation",
                    "size": len(members), "members": dict(kinds), "sample": sorted(members)[:10], "first_seen": first, "last_seen": last,
                    "evidence": {"relations": len(idx), "relation_types": sorted({edges[i]["type"] for i in idx})},
                    "links": {"graph": link or ("/graph?center=" + quote(center, safe=":") if center else None),
                              "relations": "/api/v1/graph/entities/" + quote(center, safe=":") + "/relations" if center else None}})

    for slug, c in load_clusters().items():
        n = G.eid("cluster", slug)
        idx = [i for i in adj.get(n, []) if edges[i]["type"] == "IN_CLUSTER"]
        if idx:
            add(n, "curated", str(c["name"]), "Hosts whose services match the rule of this curated cluster (a modified build of an agent).",
                c.get("match"), [edges[i]["source"] for i in idx], idx, n)
    for n in adj:
        kind = G.kind_of(n)
        if kind == "cert":
            idx = [i for i in adj[n] if edges[i]["type"] == "PRESENTS_CERT"]
            if len(idx) >= 2:
                add("group:" + n, "certificate", "Certificate " + _label(n, edges, adj, g["domains"]),
                    "Addresses presenting the very same certificate. A bundled or default certificate is shared by unrelated hosts.",
                    {"certificate_fingerprint_md5": G.value_of(n)}, [edges[i]["source"] for i in idx], idx, n)
        elif kind == "asn":
            idx = [i for i in adj[n] if edges[i]["type"] == "IN_ASN"]
            if len(idx) >= 5:
                add("group:" + n, "network", G.value_of(n), "Addresses announced by the same autonomous system. A network grouping only: "
                    "the customers of a hoster are unrelated.", {"asn": G.value_of(n)}, [edges[i]["source"] for i in idx], idx, n)
    sets: dict[tuple[str, ...], list[int]] = defaultdict(list)
    per_ip: dict[str, list[int]] = defaultdict(list)
    for i, e in enumerate(edges):
        if e["type"] == "OBSERVED_ON_IP":
            per_ip[e["target"]].append(i)
    for ip, idx in per_ip.items():
        if len(idx) >= 2:
            sets[tuple(sorted(G.value_of(edges[i]["source"]) for i in idx))].extend(idx)
    for combo, idx in sets.items():
        names = [str(tools()[a]["name"]) if a in tools() else a for a in combo]
        add("group:agents:" + "+".join(combo), "agents", " + ".join(names), "Addresses on which all these agents were observed, on any day of the history.",
            {"agents": list(combo)}, sorted({edges[i]["target"] for i in idx}), idx, None, "/graph?agent=" + ",".join(combo))
    # names and addresses linked together: connected components of the name-to-address relations
    comp: dict[str, str] = {}

    def find(x: str) -> str:
        while comp.setdefault(x, x) != x:
            comp[x] = comp[comp[x]]
            x = comp[x]
        return x
    served = [i for i, e in enumerate(edges) if e["type"] == "SERVED_ON_IP"]
    for i in served:
        comp[find(edges[i]["source"])] = find(edges[i]["target"])
    parts: dict[str, list[int]] = defaultdict(list)
    for i in served:
        parts[find(edges[i]["source"])].append(i)
    for idx in parts.values():
        members = sorted({edges[i]["source"] for i in idx} | {edges[i]["target"] for i in idx})
        if len(members) >= 3:
            center = max(members, key=lambda m: (sum(1 for i in idx if m in (edges[i]["source"], edges[i]["target"])), m))
            add("group:names:" + hashlib.sha1("|".join(members).encode()).hexdigest()[:12], "names",
                f"{sum(1 for m in members if m.startswith('domain:'))} names on {sum(1 for m in members if m.startswith('ip:'))} addresses",
                "Names and addresses linked by the scans that reached an agent under these names. A CDN front links unrelated names.",
                {"relation": "SERVED_ON_IP", "method": "connected components"}, members, idx, center)
    out.sort(key=lambda r: (-r["size"], r["id"]))
    g["groups"] = out
    return out


@route("/graph/clusters", "Groupings of entities that share a relation or a technical feature, with the rule and the evidence behind each.", "Graph",
       ("rule", "limit", "offset"), example="/api/v1/graph/clusters?rule=certificate,agents",
       description="Rules: curated (clusters.yaml), certificate (same certificate fingerprint), agents (same set of agents on an address), "
                   "names (names and addresses linked together), network (same ASN). A grouping is analytical: it never proves a common owner.")
def api_graph_clusters() -> Response:
    s = api._summary()
    rules = api._list("rule")
    api._known("rule", rules, ("curated", "certificate", "agents", "names", "network"))
    rows = [r for r in _groups(s, _index(s)) if not rules or r["rule"] in rules]
    return paged(s, rows)


def _export_header(s: dict[str, Any], data: dict[str, Any], meta: dict[str, Any]) -> list[tuple[str, str]]:
    """What every export states about itself, in a fixed order."""
    f = {k: v for k, v in meta["filters"].items() if v}
    return [("schema_version", SCHEMA_VERSION), ("generated_at", meta["generated_at"]), ("data_day", s["ref_day"]),
            ("center", data["center"] or "overview: agents and addresses running two of them or more"),
            ("depth", str(meta["depth"])), ("node_limit", str(meta["node_limit"])),
            ("filters", "; ".join(f"{k}={','.join(v) if isinstance(v, list) else v}" for k, v in sorted(f.items())) or "none"),
            ("entities", str(meta["nodes"])), ("relationships", str(meta["edges"])),
            ("status", "complete" if meta["complete"] else "partial: " + ("node limit reached; " if meta["truncated"] else "")
             + "some relations of the exported entities are not included"),
            ("time_precision", "day, UTC"), ("source", api.ATTRIBUTION),
            ("reading", "A relation is an observation, not an attribution.")]


@route("/graph/export", "The same sub-graph as /graph, as JSON, CSV (one line per relation) or GraphML.", "Graph",
       ("center", "depth", "nodes", "format", "evidence") + GRAPH_FILTERS, example="/api/v1/graph/export?center=agent:pentagi&format=graphml",
       description="Every export states its schema version, when it was generated, its centre, filters and limits, and whether it is complete or "
                   "partial: in `meta` for JSON, in leading lines starting with `#` for CSV, in graph-level `data` elements for GraphML. "
                   "Entities and relations are sorted by identifier, so two exports of the same data are identical apart from `generated_at`. "
                   "JSON carries the evidence (full with `evidence=1`), CSV the evidence types and the number of observation days, GraphML the relations and their dates.")
def api_graph_export() -> Response:
    s = api._summary()
    fmt = api._choice("format", ("json", "csv", "graphml"), "json")
    data, meta = _cut(s, _index(s), MAX_EXPORT_NODES)
    data["nodes"].sort(key=lambda n: n["id"])
    data["edges"].sort(key=lambda e: e["id"])
    head = _export_header(s, data, meta)
    name = "offensive-agency-graph-" + s["ref_day"]
    if fmt == "json":
        resp = envelope(s, data, **meta, export={k: v for k, v in head})
    elif fmt == "csv":
        buf = io.StringIO()
        for k, v in head:
            buf.write(f"# {k}: {v}\n")
        w = csv.writer(buf)
        w.writerow(["relation_id", "source", "type", "target", "confidence", "first_seen", "last_seen", "active", "observation_days", "sources", "evidence"])
        for e in data["edges"]:
            w.writerow([e["id"], e["source"], e["type"], e["target"], e["confidence"], e["first_seen"] or "", e["last_seen"] or "", int(e["active"]),
                        e["observation_count"] or "", "|".join(e["sources"]), "|".join(x["type"] for x in e["evidence"])])
        resp = Response(buf.getvalue(), mimetype="text/csv")
    else:
        keys = [("label", "node"), ("type", "node"), ("first_seen", "node"), ("last_seen", "node"),
                ("rel_type", "edge"), ("confidence", "edge"), ("rel_first_seen", "edge"), ("rel_last_seen", "edge"), ("observation_days", "edge"),
                ("sources", "edge")] + [(k, "graph") for k, _ in head]
        xml = ['<?xml version="1.0" encoding="UTF-8"?>', '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">']
        xml += [f'<key id="{k}" for="{dom}" attr.name="{k}" attr.type="string"/>' for k, dom in keys]
        xml.append('<graph id="offensive.agency" edgedefault="directed">')
        xml += [f'<data key="{k}">{escape(v)}</data>' for k, v in head]
        for n in data["nodes"]:
            xml.append(f'<node id={quoteattr(n["id"])}>' + "".join(f'<data key="{k}">{escape(str(n[k] or ""))}</data>' for k in ("label", "type", "first_seen", "last_seen")) + "</node>")
        for e in data["edges"]:
            vals = {"rel_type": e["type"], "confidence": e["confidence"], "rel_first_seen": e["first_seen"] or "", "rel_last_seen": e["last_seen"] or "",
                    "observation_days": str(e["observation_count"] or ""), "sources": ", ".join(e["sources"])}
            xml.append(f'<edge id="{e["id"]}" source={quoteattr(e["source"])} target={quoteattr(e["target"])}>'
                       + "".join(f'<data key="{k}">{escape(v)}</data>' for k, v in vals.items()) + "</edge>")
        xml += ["</graph>", "</graphml>"]
        resp = Response("\n".join(xml) + "\n", mimetype="application/xml")
    if fmt != "json":
        resp.headers["Content-Disposition"] = f'attachment; filename="{name}.{fmt}"'
    return resp
