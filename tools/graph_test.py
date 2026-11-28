"""Offline test of the relationship graph: ingest a raw directory twice, then query every graph endpoint.

    AGENTLOOK_HOME=$(pwd) python3 tools/graph_test.py data/raw/2026-11-21
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.fake_valkey import install  # noqa: E402

dbs = install()

from agentlook import db, graph, ingest, stats, store  # noqa: E402

store.client = stats.client = db.client  # type: ignore[attr-defined]

raw = Path(sys.argv[1])
hosts, decoys = ingest.classify(raw)
domains = ingest.domains(raw, hosts, decoys)
ingest.external(raw, hosts, decoys, domains)
for ip in decoys:
    hosts.pop(ip, None)
services = ingest.cohost(raw, hosts)
for ip in [ip for ip, h in hosts.items() if h.pop("_decoy", False)]:
    hosts.pop(ip)
    services.pop(ip, None)
for d in domains.values():
    d["ips"] = [ip for ip in d["ips"] if ip in hosts]
store.save(hosts, services, {"last_ingest": "graph-test", "raw_dir": str(raw)}, domains)
s = stats.build()
rels = store.relations_all()
print("relations:", {k: len(v) for k, v in rels.items()})
fails = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global fails
    fails += not ok
    print("ok  " if ok else "FAIL", name, detail)


# history: a relation that is no longer observed is kept, and its first day never moves forward
ip = next(ip for ip, h in hosts.items() if h["domains"] and len(h["tools"]) == 1)
slug = next(iter(hosts[ip]["tools"]))
key = f"agent:{slug}\tip:{ip}"
before = rels["OBSERVED_ON_IP"][key]
later = {ip: {**hosts[ip], "tools": {}, "days": {}, "families": {}, "ports": {}, "domains": [], "first_seen": "2027-01-01", "last_seen": "2027-01-02"}}
store.save(later, {ip: []}, {"last_ingest": "graph-test-2"}, {})
after = store.relations_all()
check("relation kept when no longer observed", after["OBSERVED_ON_IP"].get(key) == before)
check("no relation lost by a later ingestion", all(len(after[k]) >= len(v) for k, v in rels.items()))
name = hosts[ip]["domains"][0]["name"]
moved = {name: {**domains[name], "ips": [ip], "ip_seen": {ip: {"first": "2027-01-03", "last": "2027-01-04", "sources": ["ctiurl"]}}}}
store.save({ip: hosts[ip]}, {ip: services.get(ip, [])}, {"last_ingest": "graph-test-3"}, moved)
r = store.relations_all()["SERVED_ON_IP"][f"domain:{name}\tip:{ip}"]
check("first day kept, last day extended", r["first"] == rels["SERVED_ON_IP"][f"domain:{name}\tip:{ip}"]["first"] and r["last"] == "2027-01-04", str(r))
check("merge never downgrades a confirmed relation",
      graph.merge_one({"first": "2026-01-01", "last": "2026-01-02", "confidence": "confirmed", "sources": ["ctiscan"], "evidence": {}},
                      {"first": "2026-01-05", "last": "2026-01-05", "confidence": "probable", "sources": ["external"], "evidence": {"ports": [1]}})
      == {"first": "2026-01-01", "last": "2026-01-05", "confidence": "confirmed", "sources": ["ctiscan", "external"], "days": [], "count": 0,
          "evidence": {"ports": [1]}})
check("observation days are merged and counted once",
      graph.merge_one({"first": "2026-01-01", "last": "2026-01-02", "confidence": "confirmed", "sources": ["ctiscan"], "days": ["2026-01-01", "2026-01-02"], "count": 2, "evidence": {}},
                      {"first": "2026-01-02", "last": "2026-01-03", "confidence": "confirmed", "sources": ["ctiscan"], "days": ["2026-01-02", "2026-01-03"], "count": 2, "evidence": {}})
      ["days"] == ["2026-01-01", "2026-01-02", "2026-01-03"])

# back to the first state for the API checks
for f in dbs.values():
    f.d.clear()
store.save(hosts, services, {"last_ingest": "graph-test"}, domains)
s = stats.build()

import website.web as web  # noqa: E402

web.ping = db.ping  # type: ignore[attr-defined]
c = web.app.test_client()


def get(path: str, status: int = 200) -> dict:
    r = c.get(path)
    check(f"{r.status_code} {path}", r.status_code == status, f"({len(r.data)} bytes)")
    return r.get_json() if r.is_json else {"raw": r.data.decode()}


top = max(s["tools"], key=lambda a: s["tools"][a]["total"])
g = get(f"/api/v1/graph?center=agent:{top}&nodes=120")
ids = {n["id"] for n in g["data"]["nodes"]}
check("node limit respected", len(ids) <= 120 and g["meta"]["truncated"], f'{len(ids)} nodes, {len(g["data"]["edges"])} edges')
check("every relation links two returned nodes", all(e["source"] in ids and e["target"] in ids for e in g["data"]["edges"]))
check("every relation is typed, qualified and sourced", all(e["type"] in graph.RELATION_TYPES and e["confidence"] in graph.CONFIDENCE and e["sources"]
                                                          and e["evidence"] for e in g["data"]["edges"]))
check("centre reports its hidden relations", next(n for n in g["data"]["nodes"] if n["id"] == f"agent:{top}")["hidden"] > 0)
multi = next(ip for ip, h in hosts.items() if len(h["tools"]) >= 2 and h["c2"])
g2 = get(f"/api/v1/graph?center=ip:{multi}&depth=2")
check("agents sharing an IP are both linked", sum(1 for e in g2["data"]["edges"] if e["type"] == "OBSERVED_ON_IP" and e["target"] == f"ip:{multi}") >= 2)
check("hubs are not walked through", not any(n["type"] == "ip" and n["id"] != f"ip:{multi}" and not any(
    {e["source"], e["target"]} == {n["id"], m["id"]} for e in g2["data"]["edges"] for m in g2["data"]["nodes"] if m["type"] in ("domain", "cert"))
    for n in g2["data"]["nodes"]))
over = get("/api/v1/graph")
check("overview: agents and shared hosts", any(n["type"] == "agent" for n in over["data"]["nodes"]) and any(n["type"] == "ip" for n in over["data"]["nodes"]))
get(f"/api/v1/graph?center=agent:{top}&from={s['days'][-3]}&to={s['days'][-1]}&confidence=confirmed&types=agent,ip&relations=OBSERVED_ON_IP")
none = get(f"/api/v1/graph?center=agent:{top}&from=2030-01-01&to=2030-01-02")
check("a period without observation returns no address", not any(n["type"] == "ip" for n in none["data"]["nodes"]))
ent = get(f"/api/v1/graph/entities/ip:{multi}")
check("entity detail", ent["data"]["first_seen"] and ent["data"]["links"]["html"] == f"/host/{multi}" and "agent" in ent["data"]["related"])
rel = get(f"/api/v1/graph/entities/ip:{multi}/relations")
check("relations of an entity carry the other entity", all("entity" in r and r["evidence"] for r in rel["data"]))
hist = get(f"/api/v1/graph/entities/ip:{multi}/history")
check("history lists the days", any(r.get("days") for r in hist["data"]) and hist["meta"]["events"])
get(f"/api/v1/graph/entities/domain:{name}")
get(f"/api/v1/graph/entities/domain:{name}/history")
found = get(f"/api/v1/graph/search?q={top[:4]}")
check("search finds the agent first", found["data"][0]["id"] == f"agent:{top}")
get(f"/api/v1/graph/search?q={multi}")
cl = get("/api/v1/graph/clusters")
check("groupings: rule, criteria, evidence, never an attribution", all(r["rule"] and r["criteria"] and r["evidence"]["relations"] and r["confidence"] == "correlation" for r in cl["data"]),
      str(dict(__import__("collections").Counter(r["rule"] for r in get("/api/v1/graph/clusters?limit=10000")["data"]))))
get("/api/v1/graph/clusters?rule=agents,certificate")
ty = get("/api/v1/graph/types")
check("every relation type documents its limit", all(r["meaning"] and r["caveat"] for r in ty["data"]["relations"]))
for fmt in ("json", "csv", "graphml"):
    get(f"/api/v1/graph/export?center=ip:{multi}&depth=2&format={fmt}")
import xml.dom.minidom  # noqa: E402
xml.dom.minidom.parseString(c.get(f"/api/v1/graph/export?center=agent:{top}&format=graphml&nodes=300").data)
check("GraphML is well formed", True)
get("/api/v1/graph?center=nope", 400)
get("/api/v1/graph?center=ip:203.0.113.1", 404)
get("/api/v1/graph?center=agent:" + top + "&bogus=1", 400)
get("/api/v1/graph?types=nope", 400)
get("/api/v1/openapi.json")
get("/graph")
get(f"/graph?center=agent:{top}")
print("ALL PASSED" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
