"""Precompute everything the public pages show, so that no page computes at request time."""
from __future__ import annotations

import json
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from typing import Any

from . import store
from .db import client
from .signatures import tools

ACTIVE_DAYS = 7  # ctiscan revisits an IP about once a week: a shorter window would drop live hosts


def active_since(ref: str) -> str:
    return (date.fromisoformat(ref) - timedelta(days=ACTIVE_DAYS - 1)).isoformat()


def build() -> dict[str, Any]:
    rt, rh = client("stats"), client("hosts")
    days = sorted(rt.smembers("days"))
    if not days:
        return {}
    ref = days[-1]
    since = active_since(ref)
    slugs = list(tools())

    # per-day series: IPs seen that day, per tool
    p = rt.pipeline()
    for d in days:
        for s in slugs:
            p.scard(f"day:{d}:{s}")
    counts = p.execute()
    series = {s: [counts[i * len(slugs) + j] for i in range(len(days))] for j, s in enumerate(slugs)}

    # Distinct IPs over the seven days ending on each day: the same rule as "active".
    # One day alone only shows what the scanner visited that day, and the current day is partial.
    members = store.days_members(days, slugs)
    seen = [set().union(*members.get(d, {}).values()) if members.get(d) else set() for d in days]
    # ONYPHE alone = everything, minus what only the external source saw that day
    onyphe = [seen[i] - x for i, x in enumerate(store.external_only_days(days))]
    first = ACTIVE_DAYS - 1
    # the day in progress would replace a full day by a partial one and bend the curve down: leave it out
    last = len(days) - (1 if days[-1] == datetime.now(timezone.utc).date().isoformat() else 0)
    days7 = days[first:last]
    active7 = [len(set().union(*seen[i - first:i + 1])) for i in range(first, last)]
    active7_onyphe = [len(set().union(*onyphe[i - first:i + 1])) for i in range(first, last)]

    def window(day_sets: list[set[str]]) -> list[int]:
        """Distinct IPs over the seven days ending on each complete day, aligned with days7."""
        return [len(set().union(*day_sets[i - first:i + 1])) for i in range(first, last)]

    # The same window per agent and per cluster, for the trend of the agent cards and the cluster curves.
    tool_days = {s: [set(members.get(d, {}).get(s, ())) for d in days] for s in slugs}
    cluster_ips = {c: set(store.cluster_ips(c)) for c in _cluster_slugs()}

    active_ips = store.members("hosts", since)
    hosts = store.get_hosts(active_ips)
    per_tool: dict[str, Any] = {}
    for s in slugs:
        act = [h for h in hosts if s in h["tools"]]
        per_tool[s] = {
            "name": tools()[s]["name"],
            "active": len(act),
            "confirmed": sum(1 for h in act if h["tools"][s] == "confirmed"),
            "total": rh.zcard(f"tool:{s}"),
            "new": sum(1 for h in act if h["first_seen"] >= since),
            "countries": Counter(h["country"] or "??" for h in act).most_common(10),
            "orgs": Counter(h["org"] or "unknown" for h in act).most_common(10),
            "ports": Counter(p for h in act for p in h["ports"].get(s, [])).most_common(10),
            "active7": window(tool_days[s]),
        }
    pairs: Counter[str] = Counter()
    for h in hosts:
        k = sorted(h["tools"])
        for i in range(len(k)):
            for j in range(i + 1, len(k)):
                pairs[f"{tools()[k[i]]['name']} + {tools()[k[j]]['name']}"] += 1
    out = {
        "ref_day": ref, "active_since": since, "days": days, "series": series, "tools": per_tool,
        "days7": days7, "active7": active7, "active7_onyphe": active7_onyphe,
        "active": len(hosts), "total": rh.zcard("hosts"),
        "new": sum(1 for h in hosts if h["first_seen"] >= since),
        "multi": sum(1 for h in hosts if len(h["tools"]) >= 2),
        "with_c2": sum(1 for h in hosts if h["c2"]),
        "countries": Counter(h["country"] or "??" for h in hosts).most_common(15),
        "orgs": Counter(h["org"] or "unknown" for h in hosts).most_common(15),
        "c2": Counter(c for h in hosts for c in h["c2"]).most_common(15),
        "pairs": pairs.most_common(10),
        "kinds": dict(Counter(h.get("kind") or "hosting" for h in hosts)),
        "domains": len(store.get_domains(since)),
        "domains_cdn": sum(1 for d in store.get_domains(since) if d.get("behind_cdn")),
        "clusters": {slug: len(ips) for slug, ips in cluster_ips.items()},
        "cluster_active": {slug: sum(1 for h in hosts if h["ip"] in ips) for slug, ips in cluster_ips.items()},
        "cluster_series": {slug: window([day & ips for day in seen]) for slug, ips in cluster_ips.items()},
    }
    rt.set("summary", json.dumps(out, ensure_ascii=False))
    return out


def _cluster_slugs() -> list[str]:
    from .signatures import load_clusters
    return list(load_clusters())
