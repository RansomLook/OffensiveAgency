"""Relationship graph: entities, typed relations and the evidence behind them.

The module is pure. ``relations`` turns one ingestion (or the stored records) into
relation records, ``merge`` folds them into what the store already holds. A relation
is never deleted: when it stops being observed its ``last`` day simply stops moving.

Entity identifiers are stable and readable: ``<type>:<value>``.

    agent:<slug>      a tracked agent                 ip:<address>     an IP address (the host)
    domain:<name>     a host name                     asn:<AS number>  an autonomous system
    hoster:<name>     the organisation of an ASN      cert:<md5>       a TLS certificate, by fingerprint
    port:<number>     a port an agent answers on      service:<name>   a co-hosted C2 framework
    cluster:<slug>    a curated cluster (clusters.yaml)

A relation says what was observed, never who owns what: see ``caveat`` in RELATION_TYPES.
"""
from __future__ import annotations

from typing import Any

ENTITY_TYPES: dict[str, dict[str, str]] = {
    "agent": {"label": "Agent", "description": "Offensive AI agent or framework tracked by its fingerprints."},
    "ip": {"label": "IP address", "description": "IPv4 or IPv6 address of a host where an agent was observed. The host itself: the tracker has no other host identifier."},
    "domain": {"label": "Domain", "description": "Host name that served an agent."},
    "asn": {"label": "ASN", "description": "Autonomous system that announces the address."},
    "hoster": {"label": "Hoster", "description": "Organisation name of the autonomous system."},
    "cert": {"label": "Certificate", "description": "TLS certificate seen on a service of the host, identified by its fingerprint."},
    "port": {"label": "Port", "description": "Port on which an agent answered."},
    "service": {"label": "Service", "description": "Command and control framework seen on the same address."},
    "cluster": {"label": "Cluster", "description": "Curated group of hosts sharing a deployment detail."},
}

# confidence: what the qualification of a relation of this type can be.
#   confirmed   : observed directly, or two independent fingerprint families
#   probable    : one fingerprint family only
#   correlation : a shared technical feature; says nothing about ownership
#   unknown     : the data does not allow a qualification
CONFIDENCE: dict[str, str] = {
    "confirmed": "Observed directly by a scan, or (agent on an IP) matched by two independent fingerprint families.",
    "probable": "Agent matched on this IP by one fingerprint family only.",
    "correlation": "Shared technical feature. It groups hosts for analysis and is not a proof of common ownership.",
    "unknown": "The available data does not qualify this relation.",
}

RELATION_TYPES: dict[str, dict[str, str]] = {
    "OBSERVED_ON_IP": {
        "source": "agent", "target": "ip", "label": "observed on",
        "meaning": "The fingerprints of the agent matched a service of this address.",
        "caveat": "Says that an exposed console answered there on the days listed. It does not say who runs it or why."},
    "SERVED_ON_IP": {
        "source": "domain", "target": "ip", "label": "served from",
        "meaning": "A scan that reached the agent under this name was answered by this address.",
        "caveat": "The address can be a shared CDN or hosting front: the name then says nothing about the other sites on it."},
    "IN_ASN": {
        "source": "ip", "target": "asn", "label": "announced by",
        "meaning": "The address belongs to this autonomous system.",
        "caveat": "Network membership only. Thousands of unrelated customers share an ASN: this is never a common infrastructure."},
    "OPERATED_BY": {
        "source": "asn", "target": "hoster", "label": "operated by",
        "meaning": "Organisation name recorded for the autonomous system.",
        "caveat": "The hoster rents the address. It is not the operator of the agent."},
    "PRESENTS_CERT": {
        "source": "ip", "target": "cert", "label": "presents",
        "meaning": "A service of this address presented this exact certificate (same fingerprint).",
        "caveat": "A shared fingerprint shows a shared certificate file. Default and bundled certificates are shared by unrelated hosts: "
                  "this alone is not a proof of common ownership."},
    "EXPOSES_PORT": {
        "source": "ip", "target": "port", "label": "agent on port",
        "meaning": "An agent answered on this port of the address.",
        "caveat": "A port number is shared by every default installation. It groups nothing."},
    "COHOSTS_C2": {
        "source": "ip", "target": "service", "label": "also runs",
        "meaning": "A command and control framework was seen on the same address as the agent.",
        "caveat": "Same address, not necessarily same machine or same operator (shared hosting, address reuse)."},
    "IN_CLUSTER": {
        "source": "ip", "target": "cluster", "label": "member of",
        "meaning": "A service of this address matches the rule of this curated cluster (title, certificate name or icon).",
        "caveat": "A cluster is an analytical grouping of hosts running the same modified build. It is not an attribution."},
    "VARIANT_OF": {
        "source": "cluster", "target": "agent", "label": "variant of",
        "meaning": "The cluster groups hosts running a modified build of this agent.",
        "caveat": "Read from the published source of the variant."},
}

# Types whose nodes link too many unrelated hosts to be walked through: the graph stops at
# them unless the user centres on one. Walking through an ASN would pull every customer of a hoster.
HUB_TYPES = frozenset({"agent", "asn", "hoster", "port", "service", "cluster"})
SEP = "\t"
MAX_DAYS = 400  # observation days kept per relation; ``count`` keeps the total beyond that


def eid(kind: str, value: Any) -> str:
    return f"{kind}:{value}"


def kind_of(entity: str) -> str:
    return entity.split(":", 1)[0]


def value_of(entity: str) -> str:
    return entity.split(":", 1)[1] if ":" in entity else ""


def _day(v: Any) -> str:
    """A usable day, or '' when the record carries none (shown as unknown, never guessed)."""
    v = str(v or "")
    return v if len(v) == 10 and v[:1].isdigit() and v != "0000" else ""


def _rec(first: str, last: str, confidence: str, sources: list[str], days: list[str] | None = None, **evidence: Any) -> dict[str, Any]:
    """One relation record. ``days`` are the days it was observed; without them, its first and last day."""
    seen = sorted({d for d in (_day(x) for x in (days if days else [first, last])) if d})
    return {"first": _day(first), "last": _day(last), "confidence": confidence, "sources": sorted(set(sources)),
            "days": seen[-MAX_DAYS:], "count": len(seen),
            "evidence": {k: v for k, v in evidence.items() if v not in (None, "", [], {})}}


def _put(out: dict[str, dict[str, dict[str, Any]]], rtype: str, src: str, dst: str, rec: dict[str, Any]) -> None:
    bucket = out.setdefault(rtype, {})
    key = src + SEP + dst
    bucket[key] = merge_one(bucket[key], rec) if key in bucket else rec


def _sources(h: dict[str, Any]) -> list[str]:
    return [str(s) for s in h.get("sources") or []] or ["ctiscan"]


def relations(hosts: dict[str, dict[str, Any]], services: dict[str, list[dict[str, Any]]],
              domains: dict[str, dict[str, Any]] | None = None) -> dict[str, dict[str, dict[str, Any]]]:
    """Relation records of a set of hosts: {type: {"<source>\\t<target>": record}}.

    ``hosts`` are ingestion records (with ``days``) or stored ones (without): the days of
    an agent on an IP then fall back on the first and last day of the host.
    """
    out: dict[str, dict[str, dict[str, Any]]] = {}
    for ip, h in hosts.items():
        node = eid("ip", ip)
        first, last, src = h.get("first_seen", ""), h.get("last_seen", ""), _sources(h)
        for slug, level in (h.get("tools") or {}).items():
            days = sorted((h.get("days") or {}).get(slug, []))
            f, l = (days[0], days[-1]) if days else (first, last)
            ports = [p for p in (h.get("ports") or {}).get(slug, []) if p is not None]
            _put(out, "OBSERVED_ON_IP", eid("agent", slug), node,
                 _rec(f, l, level, src, days, families=sorted((h.get("families") or {}).get(slug, [])), ports=ports))
            for p in ports:
                _put(out, "EXPOSES_PORT", node, eid("port", p), _rec(f, l, "confirmed", src, days, agents=[slug]))
        if h.get("asn"):
            asn = str(h["asn"]).upper()
            _put(out, "IN_ASN", node, eid("asn", asn), _rec(first, last, "confirmed", src))
            if h.get("org"):
                _put(out, "OPERATED_BY", eid("asn", asn), eid("hoster", h["org"]), _rec(first, last, "confirmed", src))
        rows = services.get(ip, [])
        c2_rows = [r for r in rows if "C2" in (r.get("classes") or [])]
        for name in h.get("c2") or []:
            seen = max((_day(r.get("last_seen")) for r in c2_rows), default="") or last
            _put(out, "COHOSTS_C2", node, eid("service", name),
                 _rec(seen, seen, "confirmed", ["ctiscan"], ports=[r["port"] for r in c2_rows if r.get("port") is not None]))
        for r in rows:
            for c in r.get("certs") or []:
                if not c.get("md5"):
                    continue
                seen = _day(r.get("last_seen"))
                _put(out, "PRESENTS_CERT", node, eid("cert", c["md5"]),
                     _rec(seen, seen, "correlation", ["ctiscan"], cn=c.get("cn"), issuer=c.get("issuer"),
                          ports=[r["port"]] if r.get("port") is not None else []))
        for slug in h.get("clusters") or []:
            _put(out, "IN_CLUSTER", node, eid("cluster", slug), _rec(first, last, "correlation", src))
    for name, d in (domains or {}).items():
        seen = d.get("ip_seen") or {}
        for ip in d.get("ips") or []:
            if ip not in hosts:
                continue
            s = seen.get(ip)
            if s:  # the days of this very pair
                rec = _rec(s.get("first", ""), s.get("last", ""), "confirmed", s.get("sources") or ["ctiurl"], agents=sorted(d.get("tools") or {}))
            else:  # older records only date the name: say so
                rec = _rec(d.get("first_seen", ""), d.get("last_seen", ""), "confirmed", ["ctiurl"], agents=sorted(d.get("tools") or {}),
                           precision="days of the name, not of this pair")
            _put(out, "SERVED_ON_IP", eid("domain", name), eid("ip", ip), rec)
    return out


def merge_one(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Fold a new observation of a relation into the stored one. History only grows."""
    firsts = [d for d in (old.get("first"), new.get("first")) if d]
    lasts = [d for d in (old.get("last"), new.get("last")) if d]
    conf = new["confidence"]
    if old.get("confidence") == "confirmed" and conf == "probable":
        conf = "confirmed"  # a host confirmed once stays confirmed, as on its page
    evidence = dict(old.get("evidence") or {})
    for k, v in (new.get("evidence") or {}).items():
        if isinstance(v, list):
            evidence[k] = sorted(set(evidence.get(k) or []) | set(v), key=str)
        elif k == "precision":
            continue  # handled below
        else:
            evidence[k] = v
    # the note "days of the name" only stays while no observation dated the pair itself
    if "precision" in (new.get("evidence") or {}) and "precision" in (old.get("evidence") or {}):
        evidence["precision"] = new["evidence"]["precision"]
    else:
        evidence.pop("precision", None)
    known = set(old.get("days") or [])
    fresh = [d for d in new.get("days") or [] if d not in known]
    days = sorted(known | set(fresh))
    return {"first": min(firsts) if firsts else "", "last": max(lasts) if lasts else "", "confidence": conf,
            "sources": sorted(set(old.get("sources") or []) | set(new.get("sources") or [])),
            # records written before the days were kept only know their first and last day
            "days": days[-MAX_DAYS:], "count": int(old.get("count") or len(known)) + len(fresh), "evidence": evidence}


def merge(stored: dict[str, dict[str, Any]], fresh: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Records of ``fresh`` merged with their stored version. Returns only the ones to write."""
    return {key: merge_one(stored[key], rec) if key in stored else rec for key, rec in fresh.items()}
