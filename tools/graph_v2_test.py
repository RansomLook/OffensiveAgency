"""Offline test of the graph on a controlled data set: evidence, expansion, paths, comparison, exports.

    AGENTLOOK_HOME=$(pwd) python3 tools/graph_v2_test.py

The data set is built here, not read from ONYPHE: a simple chain, a dense star, a cycle, names and ASNs to
normalise, a relation without any dated observation, a relation seen by two sources, old and recent
observations, and two entities with no path between them. Addresses are documentation ranges.
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.fake_valkey import install  # noqa: E402

dbs = install()

from agentlook import db, graph, stats, store  # noqa: E402

store.client = stats.client = db.client  # type: ignore[attr-defined]

OLD, MID, A, B, REF = "2026-10-10", "2026-11-05", "2026-11-12", "2026-11-22", "2026-11-26"


def host(ip: str, tools: dict[str, str], days: list[str], asn: str = "AS64500", org: str = "Example Hosting", **extra) -> dict:
    return {"ip": ip, "asn": asn, "org": org, "country": "FR", "first_seen": days[0], "last_seen": days[-1], "kind": "hosting",
            "sources": extra.pop("sources", ["ctiscan"]), "domains": extra.pop("domains", []), "tools": tools,
            "families": {t: (["title", "favicon"] if lvl == "confirmed" else ["title"]) for t, lvl in tools.items()},
            "ports": {t: [8787] for t in tools}, "titles": [], "days": {t: days for t in tools}, "c2": extra.pop("c2", []),
            "classes": [], "clusters": [], "rdns": [], **extra}


def cert(md5: str, cn: str, day: str) -> dict:
    return {"port": 443, "tls": True, "tools": [], "classes": [], "products": [], "titles": [], "cert_cn": [cn],
            "certs": [{"md5": md5, "cn": cn, "issuer": "Example CA"}], "last_seen": day}


X, Y = "a" * 32, "b" * 32
hosts = {
    # simple chain and cycle: two addresses share a name and two certificates
    "192.0.2.1": host("192.0.2.1", {"artex": "confirmed"}, [A, B, REF], domains=[{"name": "dup.example.org", "tools": {"artex": "confirmed"}}],
                      sources=["ctiscan", "external"], _days_onyphe=[A, REF], _days_external=[B, REF]),
    "192.0.2.2": host("192.0.2.2", {"artex": "probable", "pentagi": "confirmed"}, [B, REF], asn="as64500", c2=["Sliver"]),
    # old observation only
    "192.0.2.3": host("192.0.2.3", {"artex": "confirmed"}, [OLD]),
    # appears between the two compared dates
    "192.0.2.4": host("192.0.2.4", {"artex": "confirmed"}, [B, REF]),
    # seen at the first compared date, not at the second
    "192.0.2.5": host("192.0.2.5", {"artex": "confirmed"}, [MID, A]),
    # no path to the others: another agent, another network
    "198.51.100.9": host("198.51.100.9", {"strix": "probable"}, [REF], asn="AS64999", org="Other Net"),
}
for i in range(1, 121):  # dense star, larger than one batch and than the node limit used below
    hosts[f"203.0.113.{i}"] = host(f"203.0.113.{i}", {"pentagi": "confirmed"}, [REF], asn="AS64501", org="Dense Net")
services = {"192.0.2.1": [cert(X, "shared.example", REF), {**cert(Y, "other.example", REF), "port": 8443}],
            "192.0.2.2": [cert(X, "shared.example", REF), {**cert(Y, "other.example", REF), "port": 8443},
                          {"port": 31337, "tls": False, "tools": [], "classes": ["C2"], "products": ["Sliver"], "titles": [], "cert_cn": [], "certs": [], "last_seen": REF}]}
domains = {"dup.example.org": {"name": "dup.example.org", "tools": {"artex": "confirmed"}, "ips": ["192.0.2.1", "192.0.2.2"], "first_seen": A, "last_seen": REF,
                               "behind_cdn": False, "ip_seen": {"192.0.2.1": {"first": A, "last": REF, "sources": ["ctiurl"]},
                                                                "192.0.2.2": {"first": B, "last": REF, "sources": ["ctiurl"]}}}}
store.save(hosts, services, {"last_ingest": "graph-v2-test"}, domains)
# a relation with no date and no evidence at all, as an incomplete record would be
store.save_relations({"PRESENTS_CERT": {"ip:192.0.2.3\tcert:" + "c" * 32: {"first": "", "last": "", "confidence": "unknown", "sources": [], "days": [], "count": 0, "evidence": {}}}})
s = stats.build()
fails = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global fails
    fails += not ok
    print("ok  " if ok else "FAIL", name, detail)


import website.web as web  # noqa: E402

web.ping = db.ping  # type: ignore[attr-defined]
c = web.app.test_client()


def get(path: str, status: int = 200) -> dict:
    r = c.get(path)
    check(f"{r.status_code} {path}", r.status_code == status, f"({len(r.data)} bytes)")
    return r.get_json() if r.is_json else {"raw": r.data.decode()}


def rel(g: dict, typ: str, src: str, dst: str) -> dict:
    return next(e for e in g["data"]["edges"] if e["type"] == typ and e["source"] == src and e["target"] == dst)


# ── normalisation ────────────────────────────────────────────────────────
check("unit: one ASN node whatever the case in the source", len({k.split("\t")[1] for k in store.relations_all()["IN_ASN"] if "192.0.2." in k}) == 1)
check("API: an identifier is canonical whatever the case", get("/api/v1/graph/entities/DOMAIN:Dup.Example.ORG")["data"]["id"] == "domain:dup.example.org"
      and get("/api/v1/graph/entities/asn:as64500")["data"]["id"] == "asn:AS64500")

# ── CA-01: detail of a relation ──────────────────────────────────────────
g = get("/api/v1/graph?center=ip:192.0.2.1&depth=2")
check("v2 header on the graph", g["meta"]["schema_version"] == "2" and g["meta"]["generated_at"] and g["meta"]["counts"]["relationships_available"] is not None
      and g["meta"]["query"]["center"] == "ip:192.0.2.1")
e = rel(g, "OBSERVED_ON_IP", "agent:artex", "ip:192.0.2.1")
d = get(e["links"]["self"])["data"]
check("CA-01 type, qualification, dates, count, sources", d["type"] == "OBSERVED_ON_IP" and d["confidence"] == "confirmed" and d["first_seen"] == A
      and d["last_seen"] == REF and d["observation_count"] == 3 and len(d["sources"]) == 2)
check("CA-01 method, explanation, limits", d["method"] and "192.0.2.1" in d["explanation"] and d["caveat"] and d["proves_common_ownership"] is False)
check("CA-01 every observation has its own id, day and source", [o["observed_at"] for o in d["observations"]] == [REF, B, A]
      and len({o["id"] for o in d["observations"]}) == 3 and all(o["source_name"] and o["reference"] for o in d["observations"]))
by_day = {o["observed_at"]: o["source_name"] for o in d["observations"]}
check("multi-source: the source of each day comes from the daily sets", by_day[A] == ["ONYPHE"] and by_day[B] == ["external source"]
      and by_day[REF] == ["ONYPHE", "external source"], str(by_day))
check("factors without aggregate score", d["confidence_score"] is None and d["confidence_model_version"] is None
      and d["confidence_factors"]["independent_sources"]["value"] == 2 and d["confidence_factors"]["independent_fingerprint_families"]["value"] == 2
      and d["confidence_factors"]["observation_days"]["value"] == 3 and d["confidence_factors"]["recency"]["value"] == 0)
ctiurl = get(rel(g, "SERVED_ON_IP", "domain:dup.example.org", "ip:192.0.2.1")["links"]["self"])["data"]
check("ONYPHE ctiscan and ctiurl are not two independent sources", ctiurl["confidence_factors"]["independent_sources"]["value"] == 1)
bare = get("/api/v1/graph/entities/ip:192.0.2.3/relations")["data"]
none = get(next(r for r in bare if r["type"] == "PRESENTS_CERT")["links"]["self"])["data"]
check("CA-01 a relation without observation says so", none["evidence_note"] and none["observations"] == [] and none["first_seen"] is None
      and none["confidence"] == "unknown" and none["freshness"]["status"] == "unknown")
old = get(next(r for r in bare if r["type"] == "OBSERVED_ON_IP")["links"]["self"])["data"]
check("old and recent are told apart", old["freshness"]["status"] == "old" and old["active"] is False and d["freshness"]["status"] == "current")
get("/api/v1/graph/relationships/rel_nope", 404)

# ── CA-02, CA-03, CA-04: bounded expansion ───────────────────────────────
star = get("/api/v1/graph?center=agent:pentagi&nodes=20")
centre = next(n for n in star["data"]["nodes"] if n["id"] == "agent:pentagi")
check("CA-03 a truncated view says so and counts what is left", star["meta"]["truncated"] and star["meta"]["complete"] is False
      and centre["available"] == 121 and centre["shown"] == 19 and centre["hidden"] == 102, str({k: centre[k] for k in ("available", "shown", "hidden")}))
seen, cursor, batches = [], None, 0
while True:
    page = get("/api/v1/graph/entities/agent:pentagi/neighbors?batch=50" + (f"&cursor={cursor}" if cursor else ""))
    batches += 1
    seen += [n["id"] for n in page["data"]["nodes"]]
    check(f"CA-02 batch {batches}: counters are consistent", page["meta"]["total"] == 121 and page["meta"]["returned"] == len(page["data"]["nodes"])
          and page["meta"]["remaining"] == 121 - len(seen) and page["meta"]["partial"] == (page["meta"]["next_cursor"] is not None))
    check(f"CA-02 batch {batches}: every relation links the entity to a returned one", all(
        {x["source"], x["target"]} & {"agent:pentagi"} and ({x["source"], x["target"]} - {"agent:pentagi"}) <= set(n["id"] for n in page["data"]["nodes"])
        for x in page["data"]["edges"]))
    cursor = page["meta"]["next_cursor"]
    if not cursor:
        break
check("CA-04 batches never repeat an entity and cover them all", len(seen) == len(set(seen)) == 121 and batches == 3)
again = get("/api/v1/graph/entities/agent:pentagi/neighbors?batch=50")
check("CA-04 the same batch twice is the same batch", [n["id"] for n in again["data"]["nodes"]] == seen[:50])
only = get("/api/v1/graph/entities/ip:192.0.2.2/neighbors?types=cert,domain&relations=PRESENTS_CERT")
check("CA-02 expansion by relation and entity type", {n["type"] for n in only["data"]["nodes"]} == {"cert"} and only["meta"]["total"] == 2)
get("/api/v1/graph/entities/agent:pentagi/neighbors?cursor=@@", 400)
get("/api/v1/graph/entities/agent:pentagi/neighbors?batch=100000", 400)

# ── CA-05, CA-06: paths ──────────────────────────────────────────────────
p = get("/api/v1/graph/paths?start=ip:192.0.2.1&end=ip:192.0.2.2&max_hops=2&max_paths=10")
mids = sorted(x["entities"][1]["id"] for x in p["data"])
check("CA-05 every 2-hop path of the cycle, none through an agent or an ASN by default",
      mids == sorted(["cert:" + X, "cert:" + Y, "domain:dup.example.org"]), str(mids))
check("CA-05 each step carries its relation, qualification and evidence", all(
    len(x["relationships"]) == x["hops"] == 2 and all(r["evidence"] and r["confidence"] and r["explanation"] and r["links"]["self"] for r in x["relationships"])
    and x["relationships"][0]["from"] == "ip:192.0.2.1" and x["relationships"][-1]["to"] == "ip:192.0.2.2" for x in p["data"]))
check("CA-06 a path is never an attribution", all("does not show" in x["interpretation"] for x in p["data"])
      and all(x["contains_correlation"] for x in p["data"] if x["entities"][1]["type"] == "cert")
      and not next(x for x in p["data"] if x["entities"][1]["type"] == "domain")["contains_correlation"])
strict = get("/api/v1/graph/paths?start=ip:192.0.2.1&end=ip:192.0.2.2&max_hops=2&exclude_confidence=correlation,unknown")
check("paths without correlation", [x["entities"][1]["id"] for x in strict["data"]] == ["domain:dup.example.org"])
long = get("/api/v1/graph/paths?start=ip:192.0.2.1&end=ip:192.0.2.2&max_hops=4&max_paths=25")
check("cycle: paths are simple (no entity twice) and sorted by length", all(len({n["id"] for n in x["entities"]}) == len(x["entities"]) for x in long["data"])
      and [x["hops"] for x in long["data"]] == sorted(x["hops"] for x in long["data"]) and len({tuple(n["id"] for n in x["entities"]) for x in long["data"]}) == len(long["data"]))
capped = get("/api/v1/graph/paths?start=ip:192.0.2.1&end=ip:192.0.2.2&max_hops=2&max_paths=1")
check("max_paths is respected and says more may exist", len(capped["data"]) == 1 and capped["meta"]["more_may_exist"])
nopath = get("/api/v1/graph/paths?start=ip:192.0.2.1&end=ip:198.51.100.9&max_hops=6")
check("CA-05 no path: explicit empty answer", nopath["data"] == [] and nopath["meta"]["found"] == 0 and nopath["meta"]["partial"] is False
      and nopath["meta"]["note"] == "No path within these limits.")
via = get("/api/v1/graph/paths?start=ip:192.0.2.1&end=ip:192.0.2.4&max_hops=2")
check("a hub is not walked through unless asked", via["data"] == [])
via = get("/api/v1/graph/paths?start=ip:192.0.2.1&end=ip:192.0.2.4&max_hops=2&through=agent,asn")
check("...and is when asked, with its caveat", {x["entities"][1]["type"] for x in via["data"]} == {"agent", "asn"}
      and all("ASN" in r["caveat"] or "operator" in r["caveat"] or "who runs" in r["caveat"] for x in via["data"] for r in x["relationships"]))
dense = get("/api/v1/graph/paths?start=ip:203.0.113.1&end=ip:203.0.113.120&max_hops=6&max_paths=25&through=agent,asn,hoster,port,ip")
check("dense graph: bounded and answered", len(dense["data"]) <= 25 and dense["meta"]["search_ms"] < 5000, f'{dense["meta"]["found"]} paths, {dense["meta"]["search_ms"]} ms')
get("/api/v1/graph/paths?start=ip:192.0.2.1", 400)
get("/api/v1/graph/paths?start=ip:192.0.2.1&end=ip:192.0.2.1", 400)
get("/api/v1/graph/paths?start=ip:192.0.2.1&end=ip:192.0.2.2&max_hops=99", 400)

# ── CA-07: comparison ────────────────────────────────────────────────────
df = get(f"/api/v1/graph/diff?center=agent:artex&at_a={A}&at_b={REF}&types=agent,ip")
st = {e["target"]: e["status"] for e in df["data"]["edges"] if e["type"] == "OBSERVED_ON_IP"}
check("CA-07 both, appeared, not observed", st.get("ip:192.0.2.1") == "both" and st.get("ip:192.0.2.4") == "appeared" and st.get("ip:192.0.2.5") == "not_observed"
      and "ip:192.0.2.3" not in st, str(st))
nodes = {n["id"]: n["status"] for n in df["data"]["nodes"]}
check("CA-07 entities follow", nodes["ip:192.0.2.4"] == "appeared" and nodes["ip:192.0.2.5"] == "not_observed" and nodes["agent:artex"] == "both")
check("CA-07 counters match the lists", df["meta"]["counts"]["relationships_appeared"] == sum(1 for e in df["data"]["edges"] if e["status"] == "appeared")
      and df["meta"]["counts"]["relationships_not_observed"] == sum(1 for e in df["data"]["edges"] if e["status"] == "not_observed"))
check("CA-07 never says removed", "removed" not in str(df["meta"]["statuses"]).replace("not a proof of removal", "") and "not a proof of removal" in df["meta"]["statuses"]["not_observed"])
check("CA-07 evidence stays reachable", all(e["links"]["self"] and e["time_basis"] for e in df["data"]["edges"]))
edge = get(f"/api/v1/graph/diff?center=agent:artex&at_a={A}&at_b={REF}&window=1&types=agent,ip")
check("date limits: a window of one day", {e["target"]: e["status"] for e in edge["data"]["edges"]}.get("ip:192.0.2.5") == "not_observed"
      and edge["meta"]["window_a"] == {"from": A, "to": A})
early = get(f"/api/v1/graph/diff?center=agent:artex&at_a=2026-01-01&at_b={REF}&types=agent,ip")
check("a date before the history is flagged", early["meta"]["before_history"] is True)
check("...and a window inside the history is not", df["meta"]["before_history"] is False)
get(f"/api/v1/graph/diff?center=agent:artex&at_b={REF}", 400)
get(f"/api/v1/graph/diff?center=agent:artex&at_a={REF}&at_b={A}", 400)
get("/api/v1/graph/diff?center=agent:artex&at_a=yesterday", 400)

# ── CA-08: filters and counters ──────────────────────────────────────────
f = get("/api/v1/graph?center=ip:192.0.2.2&confidence=confirmed")
check("CA-08 filters apply to relations and to counters alike", all(e["confidence"] == "confirmed" for e in f["data"]["edges"])
      and all(n["shown"] + n["hidden"] == n["available"] for n in f["data"]["nodes"]))
per = get(f"/api/v1/graph?center=agent:artex&from={OLD}&to={OLD}&types=agent,ip")
check("CA-08 period filter", {n["id"] for n in per["data"]["nodes"] if n["type"] == "ip"} == {"ip:192.0.2.3"})

# ── CA-10: exports ───────────────────────────────────────────────────────
j = get("/api/v1/graph/export?center=agent:pentagi&nodes=20&format=json")
check("CA-10 JSON export: schema, parameters, partial status", j["meta"]["export"]["schema_version"] == "2" and j["meta"]["export"]["status"].startswith("partial")
      and j["meta"]["export"]["center"] == "agent:pentagi" and j["meta"]["export"]["node_limit"] == "20")
full = get("/api/v1/graph/export?center=ip:198.51.100.9&depth=2&format=json&evidence=1")
check("CA-10 an export with nothing left out says complete, with full evidence on request", full["meta"]["export"]["status"] == "complete"
      and full["meta"]["complete"] and any(ev["type"] == "days_seen" and ev["details"].get("days") for e in full["data"]["edges"] for ev in e["evidence"]))
shared = get("/api/v1/graph/export?center=ip:192.0.2.1&depth=2&format=json")
check("CA-10 ...and partial as soon as one exported entity has relations outside the export", shared["meta"]["export"]["status"].startswith("partial")
      and not shared["meta"]["truncated"])
csv_a, csv_b = (c.get("/api/v1/graph/export?center=ip:198.51.100.9&depth=2&format=csv").data.decode() for _ in range(2))
strip = lambda text: [l for l in text.splitlines() if not l.startswith("# generated_at")]  # noqa: E731
check("CA-10 CSV: header lines, then one line per relation; deterministic", csv_a.startswith("# schema_version: 2\n") and "# status: complete" in csv_a
      and strip(csv_a) == strip(csv_b) and sum(1 for l in csv_a.splitlines() if l.startswith("rel_")) == full["meta"]["edges"])
import xml.dom.minidom  # noqa: E402
doc = xml.dom.minidom.parseString(c.get("/api/v1/graph/export?center=agent:pentagi&nodes=20&format=graphml").data)
gdata = {d.getAttribute("key"): d.firstChild.data for d in doc.getElementsByTagName("graph")[0].childNodes if d.nodeName == "data"}
check("CA-10 GraphML: well formed, states its version and that it is partial", gdata["schema_version"] == "2" and gdata["status"].startswith("partial")
      and len(doc.getElementsByTagName("node")) == 20)
check("CA-10 no internal field in an export", not any(k in str(j) for k in ("raw_dir", "last_ingest", "/data/raw")))

# ── CA-06 and CA-12 ──────────────────────────────────────────────────────
ty = get("/api/v1/graph/types")
check("CA-06 every relation type states what it does not prove", all(r["caveat"] for r in ty["data"]["relations"]))
groups = get("/api/v1/graph/clusters?limit=1000")
check("CA-06 groupings are correlations", all(r["confidence"] == "correlation" for r in groups["data"])
      and Counter(r["rule"] for r in groups["data"])["certificate"] == 2)
check("CA-12 v1 fields still there", all(k in g["meta"] for k in ("depth", "nodes", "edges", "node_limit", "truncated", "filters"))
      and all(k in g["data"]["edges"][0] for k in ("id", "source", "target", "type", "label", "confidence", "first_seen", "last_seen", "active", "sources", "evidence")))
check("CA-12 search", get("/api/v1/graph/search?q=dup.example")["data"][0]["id"] == "domain:dup.example.org")
get("/api/v1/graph/entities/ip:192.0.2.1/history")
get("/api/v1/graph/entities/ip:192.0.2.1/relations")
get("/api/v1/openapi.json")
page = c.get("/graph/classic?center=ip:192.0.2.1").data.decode()
check("classic page: the three modes, saving and full screen are there", all(x in page for x in ('data-mode="graph"', 'data-mode="path"', 'data-mode="compare"', "graph-save", "graph-full")))
page = c.get("/graph?center=ip:192.0.2.1").data.decode()
check("current page: the vendored library, its glue script and the link to the classic view", all(x in page for x in (
    "vendor/pivotick/pivotick.iife.js", "vendor/pivotick/pivotick.css", "js/graph-pivotick.js", "/graph/classic", "not an attribution")))
import hashlib  # noqa: E402
vendor = Path(__file__).resolve().parent.parent / "website/web/static/vendor/pivotick"
sums = dict(line.split()[::-1] for line in (vendor / "SHA256SUMS").read_text().splitlines())
check("vendored library matches its recorded checksums", all(hashlib.sha256((vendor / f).read_bytes()).hexdigest() == h for f, h in sums.items()) and len(sums) == 2)
check("the vendored bundle needs neither eval nor a remote script", not any(x in (vendor / "pivotick.iife.js").read_text(encoding="utf-8") for x in ("eval(", "new Function(", "importScripts(\"http")))
print("ALL PASSED" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
