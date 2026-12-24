"""Offline checks of the public API: ingest a raw directory in memory, then assert on every endpoint.

    AGENTLOOK_HOME=$(pwd) python3 tools/api_test.py data/raw/2026-11-21
"""
from __future__ import annotations

import ipaddress
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.fake_valkey import install  # noqa: E402

install()

from agentlook import db, ingest, stats, store  # noqa: E402

store.client = stats.client = db.client  # type: ignore[attr-defined]

raw = Path(sys.argv[1])
hosts, decoys = ingest.classify(raw)
domains = ingest.domains(raw, hosts, decoys)
for ip in decoys:
    hosts.pop(ip, None)
services = ingest.cohost(raw, hosts)
store.save(hosts, services, {"last_ingest": "offline-test", "raw_dir": str(raw), "decoys_dropped": str(len(decoys))}, domains)
s = stats.build()

import website.web as web  # noqa: E402
from website.web import api  # noqa: E402

web.ping = db.ping  # type: ignore[attr-defined]
c = web.app.test_client()
fails = 0


def check(label: str, ok: bool, detail: object = "") -> None:
    global fails
    fails += not ok
    print("ok  " if ok else "FAIL", label, "" if ok else detail)


def get(path: str, status: int = 200) -> dict:
    r = c.get(path)
    check(f"{status} {path}", r.status_code == status, f"got {r.status_code}: {r.data[:200]!r}")
    return r.get_json() if r.is_json else {"_text": r.get_data(as_text=True)}


active = [h for h in hosts.values() if h["last_seen"] >= s["active_since"]]

# every declared endpoint answers on its documented example
for e in api.ENDPOINTS:
    if "<" not in e["path"] and "indicators" not in e["example"]:
        get(e["example"] if "since=" not in e["example"] else f"/api/v1/changes?since={s['active_since']}")

# hosts: counts match the store, filters behave
j = get("/api/v1/hosts?limit=5")
check("hosts total = active", j["meta"]["total"] == len(active) == s["active"], (j["meta"]["total"], len(active)))
check("hosts page size and next", len(j["data"]) == 5 and j["meta"]["next"], j["meta"])
check("hosts sorted by last_seen desc", [h["last_seen"] for h in j["data"]] == sorted((h["last_seen"] for h in j["data"]), reverse=True))
j = get("/api/v1/hosts?scope=all&limit=1")
check("scope=all total", j["meta"]["total"] == len(hosts), (j["meta"]["total"], len(hosts)))
j = get("/api/v1/hosts?agent=pentagi&level=confirmed&limit=10000")
want = sum(1 for h in active if h["tools"].get("pentagi") == "confirmed")
check("agent+level filter", j["meta"]["total"] == want and all(any(a["slug"] == "pentagi" and a["level"] == "confirmed" for a in h["agents"]) for h in j["data"]), (j["meta"]["total"], want))
j = get("/api/v1/hosts?c2=1&multi=1&limit=10000")
check("c2+multi filter", j["meta"]["total"] == sum(1 for h in active if h["c2"] and len(h["tools"]) >= 2) and all(h["cohosting"]["c2"] and len(h["agents"]) >= 2 for h in j["data"]))
j = get("/api/v1/hosts?kind=cdn&scope=all&limit=10000")
check("kind=cdn", j["meta"]["total"] == sum(1 for h in hosts.values() if h["kind"] == "cdn") and all(h["network"]["kind"] == "cdn" for h in j["data"]))
some = next(h for h in active if h["asn"] and h["country"])
j = get(f"/api/v1/hosts?asn={some['asn'].lower().replace('as', '')}&country={some['country'].lower()}&limit=10000")
check("asn+country filter, case and prefix free", j["meta"]["total"] == sum(1 for h in active if h["asn"] == some["asn"] and h["country"] == some["country"]) > 0)
net = ipaddress.ip_network(some["ip"] + "/16", strict=False)
j = get(f"/api/v1/hosts?cidr={net}&scope=all&limit=10000")
check("cidr filter", j["meta"]["total"] == sum(1 for ip in hosts if ":" not in ip and ipaddress.ip_address(ip) in net) > 0)
j = get("/api/v1/hosts?sort=ip&limit=50&fields=ip,last_seen")
ips = [ipaddress.ip_address(h["ip"]) for h in j["data"]]
check("sort=ip ascending and fields pruned", ips == sorted(ips) and set(j["data"][0]) == {"ip", "last_seen"})
j = get("/api/v1/hosts?new=1&limit=10000")
check("new=1", j["meta"]["total"] == s["new"], (j["meta"]["total"], s["new"]))
a = get("/api/v1/hosts?limit=3&offset=0")["data"] + get("/api/v1/hosts?limit=3&offset=3")["data"]
check("pagination is contiguous", [h["ip"] for h in a] == [h["ip"] for h in get("/api/v1/hosts?limit=6")["data"]])

# strictness
for bad in ("/api/v1/hosts?agnet=artex", "/api/v1/hosts?agent=nope", "/api/v1/hosts?limit=0", "/api/v1/hosts?limit=abc", "/api/v1/hosts?c2=maybe",
            "/api/v1/hosts?cidr=1.2.3", "/api/v1/hosts?sort=org", "/api/v1/hosts?first_seen_from=yesterday", "/api/v1/hosts/notanip",
            "/api/v1/facets?by=colour", "/api/v1/changes", "/api/v1/changes?since=2999-01-01", "/api/v1/days/tomorrow", "/api/v1/hosts?fields=nope"):
    j = get(bad, 400)
    check("  error body", "error" in j and j["error"]["status"] == 400, j)
for missing in ("/api/v1/hosts/1.2.3.4", "/api/v1/agents/nope", "/api/v1/clusters/nope", "/api/v1/domains/nope.example", "/api/v1/nope", "/api/v1/days/1999-01-01"):
    j = get(missing, 404)
    check("  error body", "error" in j, j)
check("html 404 kept for pages", b"<html" in c.get("/nope").data)

# host detail
sample = next(ip for ip, h in hosts.items() if h["c2"] and len(h["tools"]) >= 2)
j = get(f"/api/v1/hosts/{sample}")["data"]
check("host detail has services and timeline", j["services"] and set(j["timeline"]) == set(hosts[sample]["tools"]) and all(j["timeline"].values()), j.get("timeline"))
check("host timeline = ingested days", all(j["timeline"][t] == hosts[sample]["days"][t] for t in hosts[sample]["tools"]))

# facets
j = get("/api/v1/facets?by=agent,country&top=1000")
check("facet agent = summary", {x["value"]: x["count"] for x in j["data"]["agent"]} == {k: v["active"] for k, v in s["tools"].items() if v["active"]})
check("facet country sums to hosts", sum(x["count"] for x in j["data"]["country"]) == j["meta"]["hosts"] == len(active))

# lookup
dom = next(iter(domains))
known = [h["ip"] for h in active[:3]]
r = c.post("/api/v1/lookup", json={"indicators": known + ["192.0.2.1", dom, "not an indicator", str(net)]})
j = r.get_json()
check("lookup POST json", r.status_code == 200 and j["meta"]["matched"] == 5 and j["data"]["not_found"] == ["192.0.2.1"] and j["data"]["invalid"] == ["not an indicator"], j["meta"])
check("lookup domain gives hosts", any(m["type"] == "domain" and m["domains"][0]["name"] == dom for m in j["data"]["matches"]))
r = c.post("/api/v1/lookup", data="\n".join(known) + "\n192.0.2.9\n", content_type="text/plain")
check("lookup POST text", r.get_json()["meta"] | {} and r.get_json()["meta"]["matched"] == 3 and r.get_json()["meta"]["not_found"] == 1)
r = c.post("/api/v1/lookup", data="\n".join(known), content_type="application/x-www-form-urlencoded")
check("lookup POST curl default content type", r.status_code == 200 and r.get_json()["meta"]["matched"] == 3, r.data[:200])
j = get(f"/api/v1/lookup?indicators={known[0]},192.0.2.1")
check("lookup GET", j["meta"]["matched"] == 1)
check("lookup too many", c.post("/api/v1/lookup", json={"indicators": [f"10.{i >> 16}.{(i >> 8) & 255}.{i & 255}" for i in range(10001)]}).status_code == 413)
check("lookup empty", c.post("/api/v1/lookup", json={"indicators": []}).status_code == 400)
check("lookup bad json", c.post("/api/v1/lookup", json={"x": 1}).status_code == 400)
check("lookup wrong method", c.delete("/api/v1/lookup").status_code == 405)

# changes
j = get(f"/api/v1/changes?since={s['active_since']}")
check("changes new = summary new", j["meta"]["new"] == s["new"], (j["meta"]["new"], s["new"]))
check("changes gone are inactive", all(x["last_seen"] < s["active_since"] for x in j["data"]["gone"]))

# days and timeline
day = s["days"][-3]
j = get(f"/api/v1/days/{day}")
check("day members = series", {a: len(v) for a, v in j["data"]["agents"].items()} == {a: s["series"][a][-3] for a in s["series"] if s["series"][a][-3]})
j = get("/api/v1/timeline?agent=artex")
check("timeline", j["data"]["total"] == s["series"]["artex"] and len(j["data"]["days"]) == len(s["days"]))

# feeds
cdn = {ip for ip, h in hosts.items() if h["kind"] == "cdn"}
t = get("/api/v1/feeds/ips.txt?scope=all")["_text"].split()
check("ips.txt drops cdn", len(t) == len(hosts) - len(cdn) and not cdn & set(t), (len(t), len(hosts), len(cdn)))
t = get("/api/v1/feeds/ips.txt?scope=all&include_cdn=1")["_text"].split()
check("ips.txt include_cdn", len(t) == len(hosts))
t = get("/api/v1/feeds/hosts.csv")["_text"].splitlines()
check("csv", len(t) == len(active) + 1 and t[0].startswith("ip,active,agents"))
t = get("/api/v1/feeds/hosts.ndjson?agent=strix")["_text"].splitlines()
check("ndjson", all(json.loads(x)["ip"] for x in t) and len(t) == s["tools"]["strix"]["active"])
j = get("/api/v1/feeds/stix.json?agent=pentagi")
kinds = [o["type"] for o in j["objects"]]
n = sum(1 for h in active if "pentagi" in h["tools"] and h["kind"] != "cdn")
check("stix counts", kinds.count("indicator") == n and kinds.count("identity") == 1 and kinds.count("relationship") >= n, (kinds.count("indicator"), n))
ids = [o["id"] for o in j["objects"]]
check("stix ids unique and stable", len(ids) == len(set(ids)) and ids == [o["id"] for o in get("/api/v1/feeds/stix.json?agent=pentagi")["objects"]])
refs = set(ids)
check("stix relationships resolve", all(o["source_ref"] in refs and o["target_ref"] in refs for o in j["objects"] if o["type"] == "relationship"))
j = get("/api/v1/feeds/misp.json?agent=pentagi")
at = j["Event"]["Attribute"]
check("misp attributes", sum(1 for x in at if x["type"] == "ip-dst") == n and len({x["uuid"] for x in at}) == len(at))
t = get("/api/v1/feeds/new.atom")["_text"]
import xml.etree.ElementTree as _ET
_A = "{http://www.w3.org/2005/Atom}"
_f = _ET.fromstring(t)
_e = _f.findall(_A + "entry")
check("atom parses, has entries, ids unique", 0 < len(_e) <= 500 and len({x.find(_A + "id").text for x in _e}) == len(_e))
check("atom filter narrows", 0 < len(_ET.fromstring(get("/api/v1/feeds/new.atom?agent=pentagi")["_text"]).findall(_A + "entry")) < len(_e))
t = get("/api/v1/feeds/suricata.rules")["_text"].splitlines()
rules = [x for x in t if x.startswith("alert ")]
sids = [x.split("sid:")[1].split(";")[0] for x in rules]
check("suricata rules", rules and len(sids) == len(set(sids)) and all(x.endswith(";)") for x in rules) and sum(x.count(",") + 1 - 1 for x in rules) > 0, len(rules))
listed = {ip for x in rules for ip in x.split("[")[1].split("]")[0].split(",")}
check("suricata IPs = active without cdn", listed == {h["ip"] for h in active if h["kind"] != "cdn"}, (len(listed), len(active)))

# caching, CORS, OpenAPI, documentation
r = c.get("/api/v1/agents")
tag = r.headers.get("ETag")
check("etag and cors", bool(tag) and r.headers.get("Access-Control-Allow-Origin") == "*" and "max-age" in r.headers.get("Cache-Control", ""))
check("304 on If-None-Match", c.get("/api/v1/agents", headers={"If-None-Match": tag}).status_code == 304)
check("etag differs per URL", c.get("/api/v1/clusters").headers.get("ETag") != tag)
check("preflight", c.options("/api/v1/lookup").headers.get("Access-Control-Allow-Headers") == "Content-Type")
spec = get("/api/v1/openapi.json")
ops = [op["operationId"] for p in spec["paths"].values() for op in p.values()]
check("openapi covers every endpoint", len(spec["paths"]) == len(api.ENDPOINTS) and len(ops) == len(set(ops)) and "post" in spec["paths"]["/lookup"], len(spec["paths"]))
page = c.get("/api")
check("documentation page lists every endpoint", page.status_code == 200 and all(("/api/v1" + e["path"]).replace("<", "&lt;").replace(">", "&gt;").encode() in page.data for e in api.ENDPOINTS))
j = get("/api/v1/agents")["data"]
from agentlook.signatures import catalog, tools as sig_tools  # noqa: E402
check("agents: tracked first, then reviewed", [a["slug"] for a in j if a["tracked"]] != [] and len(j) == len(sig_tools()) + len(catalog()) and not j[-1]["tracked"] and j[-1]["links"]["hosts"] is None)
check("agents?tracked filter", len(get("/api/v1/agents?tracked=1")["data"]) == len(sig_tools()) and len(get("/api/v1/agents?tracked=0")["data"]) == len(catalog()))
for slug in list(sig_tools()) + list(catalog()):
    d = c.get(f"/api/v1/agents/{slug}").get_json()["data"]
    check(f"profile {slug}", d["profile"].get("details") and d["profile"].get("traces") and ("detection" in d) == d["tracked"] and c.get(f"/agent/{slug}").status_code == 200)
j = get("/api/v1/agents/artex")["data"]
check("agent detail has fingerprints and series", j["detection"]["fingerprints"] and len(j["series"]["hosts"]) == len(s["days"]))
j = get("/api/v1/clusters/antifox?limit=10000")
check("cluster hosts", j["meta"]["total"] == s["clusters"]["antifox"] == j["cluster"]["hosts"], (j["meta"]["total"], s["clusters"]["antifox"]))
check("legacy exports untouched", c.get("/api/hosts.json").status_code == 200 and c.get("/api/ips.txt").status_code == 200)

j = get("/api/v1/hosts?org=a%20b&limit=1&scope=all")
j = get("/api/v1/hosts?q=net&limit=2")
check("next link is a valid URL that works", j["meta"]["next"] and c.get(j["meta"]["next"]).status_code == 200, j["meta"]["next"])
j = get("/api/v1/c2?scope=all")
check("c2 links work", j["data"] and all(c.get(x["links"]["hosts"]).get_json()["meta"]["total"] == x["hosts"] for x in j["data"]), j["data"][:2])

# map: per-day counts agree with the day sets and with the host filters
m = get("/api/v1/map")["data"]
check("map covers every day", m["days"] == s["days"] and all(len(v) == len(s["days"]) for v in m["countries"].values()))
check("map daily total = sum of countries", all(sum(v[i] for v in m["countries"].values()) == m["total"][i] for i in range(len(m["days"]))))
day = s["days"][-2]
seen_that_day = set().union(*store.day_members(day, list(s["series"])).values())
check("map day total = distinct IPs of the day", m["total"][-2] == len(seen_that_day & set(hosts)), (m["total"][-2], len(seen_that_day)))
check("map period over the whole history = every host", m["period"]["total"] == len(hosts) == sum(m["period"]["countries"].values()), (m["period"]["total"], len(hosts)))
f = get(f"/api/v1/map?agent=artex&c2=1&from={day}&to={day}")["data"]
want = [h for ip, h in hosts.items() if ip in store.day_members(day, ["artex"])["artex"] and h["c2"]]
check("map filters and one-day period", f["period"]["total"] == len(want) == f["total"][-2], (f["period"]["total"], len(want)))
check("map agent detail", all(sum(a[i] for a in f["agents"][cc].values()) == v[i] for cc, v in f["countries"].items() for i in range(len(f["days"]))))
get(f"/api/v1/map?from={s['days'][-1]}&to={s['days'][0]}", 400)
get("/api/v1/map?scope=all", 400)
page = c.get("/map")
check("map page", page.status_code == 200 and b'data-cc="HK"' in page.data and b"connect-src 'self'" in page.headers["Content-Security-Policy"].encode())

# false positives: applied when the store is read, so the same records are tagged, hidden, then shown again
from agentlook import notify  # noqa: E402

real_fp = store.load_false_positives
fp_ip = next((ip for ip, h in hosts.items() if ip in {x["ip"] for x in active} and h["clusters"] and h["domains"]),
             next(ip for ip in hosts if ip in {x["ip"] for x in active}))
fp_dom = next(n for n, d in domains.items() if fp_ip not in d["ips"])
FP = {"ips": {fp_ip: {"confirmed": "2026-12-24", "reason": "test"}}, "domains": {fp_dom: {"confirmed": "2026-12-24", "reason": "test"}}}


def use_fp(fp: dict) -> dict:
    store.load_false_positives = notify.load_false_positives = lambda: fp  # type: ignore[assignment]
    db.client("config").hset("meta", mapping={"last_ingest": f"offline-test-{len(fp['ips'])}"})
    web._stamp[:] = [0.0, ""]
    return stats.build()


s2 = use_fp(FP)
check("fp: total and active drop by one", (s2["total"], s2["active"]) == (s["total"] - 1, s["active"] - 1), (s2["total"], s2["active"]))
check("fp: hosts list leaves it out", fp_ip not in {h["ip"] for h in get("/api/v1/hosts?scope=all&limit=10000")["data"]}
      and get("/api/v1/hosts?limit=1")["meta"]["total"] == s2["active"])
j = get(f"/api/v1/hosts/{fp_ip}")["data"]
check("fp: host record kept, tagged, inactive", j["false_positive"]["reason"] == "test" and j["active"] is False and j["timeline"], j.get("false_positive"))
page = c.get(f"/host/{fp_ip}")
check("fp: host page shows the banner", page.status_code == 200 and b"Confirmed false positive" in page.data and b"Explore relations" not in page.data)
r = c.post("/api/v1/lookup", json={"indicators": [fp_ip, fp_dom, str(ipaddress.ip_network(fp_ip + "/32"))]}).get_json()
check("fp: lookup answers false_positives, not matches", r["meta"]["matched"] == 0 and r["meta"]["false_positives"] == 3
      and r["data"]["not_found"] == [] and {x["type"] for x in r["data"]["false_positives"]} == {"ip", "domain", "cidr"}, r["meta"])
for feed in ("/api/v1/feeds/ips.txt?scope=all&include_cdn=1", "/api/ips.txt?scope=all", "/api/v1/feeds/hosts.csv", "/api/v1/feeds/suricata.rules",
             "/api/v1/feeds/stix.json?scope=all", "/api/v1/feeds/misp.json?scope=all", "/api/hosts.csv"):
    r = c.get(feed)
    check(f"fp: {feed} leaves it out", r.status_code == 200 and fp_ip.encode() not in r.data)
for feed in ("/api/v1/feeds/domains.txt?scope=all", "/api/domains.txt?scope=all"):
    r = c.get(feed)
    check(f"fp: {feed} leaves the name out", r.status_code == 200 and fp_dom not in r.get_data(as_text=True).split())
check("fp: domain list leaves it out", fp_dom not in {d["name"] for d in get("/api/v1/domains?scope=all&limit=10000")["data"]})
j = get(f"/api/v1/domains/{fp_dom}")["data"]
check("fp: domain record kept, tagged", j["false_positive"]["reason"] == "test" and j["active"] is False)
check("fp: day sets and series", all(fp_ip not in ips for d in s2["days"] for ips in store.day_members(d, list(s2["series"])).values())
      and sum(map(sum, s2["series"].values())) < sum(map(sum, s["series"].values())))
check("fp: graph has no node for it", c.get(f"/api/v1/graph/entities/ip:{fp_ip}").status_code == 404
      and c.get(f"/api/v1/graph/entities/domain:{fp_dom}").status_code == 404)
for cl in hosts[fp_ip]["clusters"]:
    check(f"fp: cluster {cl} drops it", s2["clusters"][cl] == s["clusters"][cl] - 1 and fp_ip not in store.cluster_ips(cl))
check("fp: never announced", notify.run({fp_ip: hosts[fp_ip]}, dry=True) == 0)
s3 = use_fp({"ips": {}, "domains": {}})
check("fp: taking it off the list brings everything back", (s3["total"], s3["active"], s3["series"]) == (s["total"], s["active"], s["series"])
      and fp_ip in {h["ip"] for h in get("/api/v1/hosts?scope=all&limit=10000")["data"]} and "false_positive" not in get(f"/api/v1/hosts/{fp_ip}")["data"])
store.load_false_positives = notify.load_false_positives = real_fp  # type: ignore[assignment]

# MISP warning lists: a tag on the record, nothing hidden; exclusion; wrong attribute types ignored; MISP feed clears to_ids
import tempfile  # noqa: E402

from agentlook import warninglists as wl  # noqa: E402

real_wl_settings = wl.settings
wl_ip = next(h["ip"] for h in active if "confirmed" in h["tools"].values() and h["kind"] != "cdn")
other_ip = next(h["ip"] for h in active if h["ip"] != wl_ip)
dom2 = next(n for n in domains if n.count(".") >= 2)
with tempfile.TemporaryDirectory() as tmp:
    def mklist(lid: str, kind: str, attrs: list[str], values: list[str]) -> None:
        (Path(tmp) / "lists" / lid).mkdir(parents=True)
        (Path(tmp) / "lists" / lid / "list.json").write_text(json.dumps(
            {"name": f"Test {lid}", "type": kind, "matching_attributes": attrs, "list": values, "version": 1, "description": "test"}))

    mklist("fake-cloud", "cidr", ["ip-dst", "ip-src"], [str(ipaddress.ip_network(wl_ip + "/32"))])
    mklist("fake-top", "hostname", ["hostname", "domain"], ["." + dom2.split(".", 1)[1]])
    mklist("fake-hashes", "string", ["sha256"], [wl_ip, dom2])
    mklist("fake-excluded", "cidr", ["ip-dst"], [other_ip])

    def use_wl(exclude: set[str]) -> dict:
        wl.settings = lambda: {"dir": Path(tmp), "repo": "", "exclude": exclude}  # type: ignore[assignment]
        rep = wl.apply()
        web._stamp[:] = [0.0, ""]
        return rep

    rep = use_wl({"fake-excluded"})
    check("wl: report", rep["lists"] == 3 and rep["used"] == 2 and rep["ips"] == 1 and rep["names"] >= 1, rep)
    j = get(f"/api/v1/hosts/{wl_ip}")["data"]
    check("wl: host tagged, still active", [x["id"] for x in j["warninglists"]] == ["fake-cloud"] and j["active"] is True, j["warninglists"])
    check("wl: excluded list and hash list ignored", get(f"/api/v1/hosts/{other_ip}")["data"]["warninglists"] == [])
    check("wl: nothing hidden", get("/api/v1/hosts?limit=1")["meta"]["total"] == s["active"] and wl_ip in get("/api/v1/feeds/ips.txt")["_text"].split())
    j = get(f"/api/v1/domains/{dom2}")["data"]
    check("wl: hostname list covers subdomains", "fake-top" in [x["id"] for x in j["warninglists"]], j["warninglists"])
    r = c.post("/api/v1/lookup", json={"indicators": [wl_ip]}).get_json()
    check("wl: lookup carries the tag", r["data"]["matches"][0]["hosts"][0]["warninglists"][0]["id"] == "fake-cloud")
    at = {x["value"]: x for x in get("/api/v1/feeds/misp.json")["Event"]["Attribute"]}
    check("wl: MISP feed clears to_ids and says why", at[wl_ip]["to_ids"] is False and "MISP warning lists: Test fake-cloud" in at[wl_ip]["comment"])
    check("wl: page shows it", b"MISP warning lists" in c.get(f"/host/{wl_ip}").data)
    mem = {wl_ip: {}}
    wl.apply(mem)
    check("wl: records of an ingestion are tagged in memory", [x["id"] for x in mem[wl_ip]["warninglists"]] == ["fake-cloud"])
    use_wl({"fake-excluded", "fake-cloud"})
    check("wl: excluding a list clears its tags", get(f"/api/v1/hosts/{wl_ip}")["data"]["warninglists"] == []
          and get("/api/v1/feeds/misp.json")["Event"]["Attribute"] and {x["value"]: x for x in get("/api/v1/feeds/misp.json")["Event"]["Attribute"]}[wl_ip]["to_ids"] is True)
wl.settings = real_wl_settings  # type: ignore[assignment]

import time  # noqa: E402
for label, call in (("map whole history", lambda: c.get("/api/v1/map?kind=hosting")),
                    ("hosts limit=10000 scope=all", lambda: c.get("/api/v1/hosts?scope=all&limit=10000")),
                    ("stix scope=all", lambda: c.get("/api/v1/feeds/stix.json?scope=all")),
                    ("misp scope=all", lambda: c.get("/api/v1/feeds/misp.json?scope=all")),
                    ("facets all", lambda: c.get("/api/v1/facets?scope=all&by=agent,country,asn,org,port,kind,c2,cluster&top=1000")),
                    ("lookup 10000 IPs + 200 networks", lambda: c.post("/api/v1/lookup", json={"indicators": list(hosts)[:9800] + [f"{i}.0.0.0/8" for i in range(1, 201)]}))):
    t0 = time.perf_counter()
    r = call()
    print(f"time {time.perf_counter() - t0:6.2f}s  {len(r.data) / 1e6:5.1f} MB  {r.status_code}  {label}")

print(f"\n{'ALL PASSED' if not fails else str(fails) + ' FAILED'}")
sys.exit(1 if fails else 0)
