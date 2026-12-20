"""Offline end-to-end test: ingest a raw directory into in-memory databases, then hit every page.

    AGENTLOOK_HOME=$(pwd) python3 tools/offline_test.py data/raw/2026-11-21
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.fake_valkey import install  # noqa: E402

install()

from agentlook import db, ingest, stats, store  # noqa: E402

# modules that imported the names before install() need the patched ones
store.client = stats.client = db.client  # type: ignore[attr-defined]

raw = Path(sys.argv[1])
from agentlook.signatures import catalog, tools as _tools  # noqa: E402

both = sorted(set(catalog()) & set(_tools()))
assert not both, f"listed both as tracked (sigs.yaml) and as not tracked (catalog.yaml): {both}"
hosts, decoys = ingest.classify(raw)
domains = ingest.domains(raw, hosts, decoys)
only = ingest.external(raw, hosts, decoys, domains)
for ip in decoys:
    hosts.pop(ip, None)
services = ingest.cohost(raw, hosts)
for ip in [ip for ip, h in hosts.items() if h.pop("_decoy", False)]:
    hosts.pop(ip)
    services.pop(ip, None)
print("external source: only there =", only, "| seen by both =", sum(1 for h in hosts.values() if "external" in h["sources"] and len(h["sources"]) > 1))
store.save(hosts, services, {"last_ingest": "offline-test", "raw_dir": str(raw), "decoys_dropped": str(len(decoys))}, domains)
s = stats.build()
print(f"tracked={len(hosts)} decoys={len(decoys)} active={s['active']} total={s['total']} new={s['new']} multi={s['multi']} c2={s['with_c2']}")
print("window:", s["active_since"], "->", s["ref_day"], "| days:", len(s["days"]))
for slug, t in s["tools"].items():
    print(f"  {t['name']:18} total={t['total']:5} active={t['active']:5} confirmed(active)={t['confirmed']:5}")
levels: dict[str, list[int]] = {}
for h in hosts.values():
    for slug, lvl in h["tools"].items():
        levels.setdefault(slug, [0, 0])[lvl == "probable"] += 1
print("confirmed/probable over the month:", {k: tuple(v) for k, v in levels.items()})
print("kinds:", s["kinds"], "| domains:", s["domains"], "behind cdn:", s["domains_cdn"], "| hosts from ctiurl only:", sum(1 for h in hosts.values() if h["sources"] == ["ctiurl"]))
print("clusters:", s["clusters"], "| c2:", s["c2"][:6])

import website.web as web  # noqa: E402

web.ping = db.ping  # type: ignore[attr-defined]
c = web.app.test_client()
sample = next(ip for ip, h in hosts.items() if h["c2"] and len(h["tools"]) >= 2)
paths = ["/", "/?scope=all&c2=1", "/?q=tencent&level=confirmed&page=2", "/stats", "/agents", "/about", f"/host/{sample}",
         "/host/1.2.3.4", "/host/notanip", "/clusters", "/cluster/bob-research-labs", "/cluster/antifox", "/cluster/nope", "/api/ips.txt?tool=pentagi",
         "/api/hosts.csv?c2=1", "/favicon.ico", "/robots.txt", "/sitemap.xml", "/static/js/app.js", "/static/img/logo.png", "/api/domains.txt", "/api/domains.txt?tool=pentagi", "/?kind=cdn", "/?domain=1&q=artex", "/api/hosts.json?tool=strix", f"/api/host/{sample}", "/api/stats.json", "/api/ips.txt?tool=nope", "/api", "/map", "/graph", f"/graph?center=ip:{sample}&depth=2", "/graph/classic", f"/graph/classic?mode=path&start=ip:{sample}", "/static/vendor/pivotick/pivotick.iife.js", "/static/js/graph-pivotick.js", "/api/v1/graph", f"/api/v1/graph/entities/ip:{sample}"]
paths += [f"/agent/{slug}" for slug in s["tools"]]
paths += ["/rules", "/rules/guide", "/map?mode=compare", "/rules/README.md", "/rules/suricata/offensive-agency.rules", "/rules/sigma/ARTEX_1.yml", "/rules/yara/ARTEX.yar",
          "/rules/offensive-agency-rules.zip", "/agent/artex/suricata.rules", "/agent/vulnhunter-capitalone", "/rules/../config/generic.json",
          "/rules/sigma/nope.yml", "/rules/sigma", "/rules/..%2fREADME.md", "/agent/nope/suricata.rules",
          "/agent/artex/rules.zip", "/agent/vulnhunter-capitalone/rules.zip", "/agent/nope/rules.zip"]
for p in paths:
    r = c.get(p)
    print(r.status_code, len(r.data), p)
