"""Turn a raw ONYPHE export directory into tracker records.

Layout of a raw directory (written by ``agentlook.fetch``)::

    <raw>/device.ndjson                      documents of the "Offensive Agent" class
    <raw>/<tool>/<indicator>.ndjson          one export per indicator of sigs.yaml
    <raw>/cohost/batch_*.ndjson              every service of the tracked IPs
    <raw>/ctiurl/device.ndjson               same two exports on category:ctiurl,
    <raw>/ctiurl/<tool>/<indicator>.ndjson   which is keyed by host name, not by IP

The module is pure: it reads files and returns dictionaries. ``agentlook.store``
writes them to Valkey.
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
from typing import Any, Iterator

from .signatures import load_clusters, load_networks, tools

DECOY_SERVICES = 150  # an IP answering on that many ports is a decoy fleet, not a host
EXTERNAL_DECOY_PORTS = 20  # the external source gives no service count: same agent on that many ports = decoy
EXTERNAL_WINDOW_DAYS = 30  # same depth as the ONYPHE window
OS_PRODUCTS = {"Linux Kernel", "Windows", "FreeBSD"}
PLAIN_CLASSES = {"Web Server", "Remote Access Control", "Undefined", "Offensive Agent"}


def _list(x: Any) -> list[Any]:
    return x if isinstance(x, list) else ([] if x is None else [x])


def _docs(path: Path) -> Iterator[dict[str, Any]]:
    if not path.exists():
        return
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict) and isinstance(d.get("ip"), dict) and d["ip"].get("dest"):
                yield d


def _title(d: dict[str, Any]) -> str | None:
    t = _list(((d.get("html") or {}).get("title") or {}).get("raw"))
    return str(t[0]) if t else None


def _is_decoy(d: dict[str, Any]) -> bool:
    if "honeypot" in _list(d.get("tag")):
        return True
    return any((s or 0) >= DECOY_SERVICES for s in _list((d.get("services") or {}).get("count")))


def _day(d: dict[str, Any]) -> str:
    """Observation day of a document, from ``@timestamp`` only.

    ``seen_date`` is not trusted: CLI 4.20.2 rewrites it to the current day in ``-fields`` answers.
    """
    day = str(d.get("@timestamp") or "")[:10]
    return day if re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) else ""


def _new_host() -> dict[str, Any]:
    return {"families": defaultdict(set), "ports": defaultdict(set), "titles": set(), "days": defaultdict(set),
            "first": "9999", "last": "0000", "asn": None, "org": None, "country": None, "tags": set()}


def network_kind(org: str | None, tags: set[str]) -> str:
    """cdn / cloud / hosting. See signatures/networks.yaml."""
    org = (org or "").lower()
    if "cdn" in tags or any(c.lower() in org for c in load_networks()["cdn_orgs"]):
        return "cdn"
    return "cloud" if "cloud" in tags else "hosting"


def _levels(families: dict[str, set[str]]) -> dict[str, str]:
    """Apply the two-family rule to {tool: families}."""
    levels: dict[str, str] = {}
    for slug, fams in families.items():
        spec = tools()[slug]
        if len(fams) >= 2 or fams & set(spec.get("strong", [])):
            levels[slug] = "confirmed"
        elif fams and not fams <= set(spec.get("weak", [])):
            levels[slug] = "probable"
    return levels


def _matches(raw: Path, ctiurl: bool = False) -> Iterator[tuple[dict[str, Any], str, str]]:
    """Yield (document, tool, family) for every fingerprint export under ``raw``."""
    products = {spec["onyphe_product"]: slug for slug, spec in tools().items() if spec.get("onyphe_product")}
    for d in _docs(raw / "device.ndjson"):
        for p in _list((d.get("component") or {}).get("product")):
            if p in products:
                yield d, products[p], "onyphe"
    for slug, spec in tools().items():
        for ind in spec["indicators"]:
            if ctiurl and ind.get("ctiurl") is False:
                continue
            for d in _docs(raw / slug / f"{ind['name']}.ndjson"):
                if "title_in" in ind and _title(d) not in ind["title_in"]:
                    continue
                if "title_re" in ind and not re.search(ind["title_re"], _title(d) or ""):
                    continue
                if "port" in ind and (d.get("tcp") or {}).get("dest") != ind["port"]:
                    continue
                yield d, slug, ind["family"]


def classify(raw: Path) -> tuple[dict[str, dict[str, Any]], set[str]]:
    """Return ({ip: host}, decoys). A host lists its tools, each with a level."""
    hosts: dict[str, dict[str, Any]] = defaultdict(_new_host)
    decoys: set[str] = set()

    def seen(d: dict[str, Any], tool: str, family: str) -> None:
        ip = d["ip"]["dest"]
        h = hosts[ip]
        h["families"][tool].add(family)
        port = (d.get("tcp") or {}).get("dest")
        if port is not None:
            h["ports"][tool].add(port)
        day = _day(d)
        if day:
            h["first"], h["last"] = min(h["first"], day), max(h["last"], day)
            h["days"][tool].add(day)
        t = _title(d)
        if t:
            h["titles"].add(t)
        for k in ("asn", "organization", "country"):
            v = d["ip"].get(k)
            if v:
                h["org" if k == "organization" else k] = v
        h["tags"].update(str(x) for x in _list(d.get("tag")))
        if _is_decoy(d):
            decoys.add(ip)

    for d, slug, family in _matches(raw):
        seen(d, slug, family)

    out: dict[str, dict[str, Any]] = {}
    for ip, h in hosts.items():
        if ip in decoys:
            continue
        levels = _levels(h["families"])
        if not levels:
            continue
        out[ip] = {
            "ip": ip, "asn": h["asn"], "org": h["org"], "country": h["country"],
            "first_seen": h["first"], "last_seen": h["last"],
            "kind": network_kind(h["org"], h["tags"]), "sources": ["ctiscan"], "domains": [],
            "tools": levels,
            "families": {t: sorted(f) for t, f in h["families"].items() if t in levels},
            "ports": {t: sorted(p) for t, p in h["ports"].items() if t in levels},
            "titles": sorted(h["titles"])[:8],
            "days": {t: sorted(d) for t, d in h["days"].items() if t in levels},
        }
    return out, decoys


def cohost(raw: Path, hosts: dict[str, dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Attach to every tracked IP the services ctiscan saw on it, and flag C2 and clusters.

    Updates ``hosts`` in place (keys ``c2``, ``classes``, ``clusters``) and returns {ip: [service]}.
    """
    svc: dict[str, dict[Any, dict[str, Any]]] = defaultdict(dict)
    prod_total: Counter[str] = Counter()
    prod_c2: Counter[str] = Counter()
    decoy_ips: set[str] = set()
    for path in sorted((raw / "cohost").glob("batch_*.ndjson")):
        for d in _docs(path):
            ip = d["ip"]["dest"]
            if ip not in hosts:
                continue
            if _is_decoy(d):
                decoy_ips.add(ip)
            port = (d.get("tcp") or {}).get("dest")
            s = svc[ip].setdefault(port, {"classes": set(), "products": set(), "titles": set(), "cert_cn": set(), "favicons": set(), "certs": {}, "last": "0000", "tls": False})
            classes = [str(x) for x in _list((d.get("app") or {}).get("device"))]
            prods = {str(x) for x in _list((d.get("component") or {}).get("product"))}
            for p in prods:
                prod_total[p] += 1
                prod_c2[p] += "C2" in classes
            s["classes"].update(classes)
            s["products"].update(prods - OS_PRODUCTS)
            t = _title(d)
            if t:
                s["titles"].add(t)
            s["cert_cn"].update(str(x) for x in _list(((d.get("cert") or {}).get("subject") or {}).get("cn")))
            s["favicons"].update(str(x) for x in _list(((d.get("favicon") or {}).get("data") or {}).get("md5")))
            cert = d.get("cert") or {}
            for fp in _list((cert.get("fingerprint") or {}).get("md5")):
                # the fingerprint identifies the certificate: the CN alone is shared by unrelated default certificates
                s["certs"].setdefault(str(fp), {"md5": str(fp), "cn": next((str(x) for x in _list((cert.get("subject") or {}).get("cn"))), ""),
                                                "issuer": next((str(x) for x in _list((cert.get("issuer") or {}).get("cn"))), "")})
            s["last"] = max(s["last"], _day(d))
            s["tls"] = s["tls"] or (d.get("app") or {}).get("tls") == "true"
            h = hosts[ip]
            h.setdefault("_tags", set()).update(str(x) for x in _list(d.get("tag")))
            for dns in _list(((d.get("dns") or {}).get("reverse") or {}).get("hostname")):
                h.setdefault("rdns", set()).add(str(dns))

    # A product is a C2 framework when ONYPHE classes at least 90 % of its documents as C2.
    # This drops the web components (Nginx, jQuery...) that ride on the same documents.
    c2_products = {p for p in prod_total if prod_c2[p] / prod_total[p] >= 0.9}
    rules = load_clusters()
    out: dict[str, list[dict[str, Any]]] = {}
    for ip, h in hosts.items():
        port_tools: dict[Any, list[str]] = defaultdict(list)
        for t, ports in h["ports"].items():
            for p in ports:
                port_tools[p].append(t)
        c2: set[str] = set()
        classes: set[str] = set()
        clusters: set[str] = set()
        rows = []
        for port, s in sorted(svc.get(ip, {}).items(), key=lambda x: (x[0] is None, x[0] or 0)):
            if "C2" in s["classes"]:
                c2.update((s["products"] & c2_products) or {"unnamed C2"})
            classes.update(s["classes"] - PLAIN_CLASSES)
            for slug, rule in rules.items():
                for m in rule["match"]:
                    if "title_contains" in m and any(m["title_contains"].lower() in t.lower() for t in s["titles"]):
                        clusters.add(slug)
                    if "cert_cn" in m and m["cert_cn"] in s["cert_cn"]:
                        clusters.add(slug)
                    if "favicon_md5" in m and m["favicon_md5"] in s["favicons"]:
                        clusters.add(slug)
            rows.append({"port": port, "tls": s["tls"], "tools": sorted(port_tools.get(port, [])),
                         "classes": sorted(s["classes"]), "products": sorted(s["products"]),
                         "titles": sorted(s["titles"])[:3], "cert_cn": sorted(s["cert_cn"])[:3],
                         "certs": [s["certs"][k] for k in sorted(s["certs"])[:5]], "last_seen": s["last"]})
        for slug, rule in rules.items():
            if any(m.get("family") in h.get("families", {}).get(rule["tool"], ()) for m in rule["match"] if "family" in m):
                clusters.add(slug)
        if h["sources"] == ["external"] and decoy_ips and ip in decoy_ips:
            h["_decoy"] = True  # ONYPHE knows this IP as a decoy: the external source cannot tell
        h["c2"] = sorted(c2)
        h["classes"] = sorted(classes)
        h["clusters"] = sorted(clusters)
        h["rdns"] = sorted(h.get("rdns", ()))[:3]
        # the wider view of co-hosting can reveal a CDN or cloud tag the fingerprint documents lacked
        seen_kind = network_kind(h["org"], h.pop("_tags", set()))
        if h["kind"] == "hosting" or seen_kind == "cdn":
            h["kind"] = seen_kind
        out[ip] = rows
    return out


def external(raw: Path, hosts: dict[str, dict[str, Any]], decoys: set[str],
             domains: dict[str, dict[str, Any]] | None = None) -> int:
    """Merge the hosts of the external sources (see ``agentlook.external``) into ``hosts``.

    Reads every ``<day>/external`` directory next to ``raw`` that falls inside the window, since
    that source is fetched one day at a time. The families are those of sigs.yaml: a clue that
    both sources saw counts once. Returns the number of IPs that only the external source saw.
    """
    from .external import load_queries

    queries = load_queries()
    agg: dict[str, dict[str, Any]] = defaultdict(_new_host)
    names: dict[str, dict[str, Any]] = {}
    ref = raw.name if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw.name) else "9999-12-31"
    for base in sorted(raw.parent.glob("*/external/*")):
        day = base.name
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) or day > ref:
            continue
        if ref != "9999-12-31" and (date.fromisoformat(ref) - date.fromisoformat(day)).days >= EXTERNAL_WINDOW_DAYS:
            continue
        for slug, specs in queries.items():
            if slug not in tools():
                continue
            for spec in specs:
                for d in _docs(base / slug / f'{spec["file"]}.ndjson'):
                    if "title_re" in spec and not re.search(spec["title_re"], _title(d) or ""):
                        continue
                    name = str((d.get("http") or {}).get("hostname") or "").lower().rstrip(".")
                    if name.replace(".", "").isdigit() or ":" in name:
                        name = ""  # an IP literal is not a name
                    vendor = tools()[slug].get("vendor_domains", [])
                    if name and any(name == v or name.endswith("." + v) for v in vendor):
                        continue  # the vendor own site is not an exposed instance
                    if name:
                        n = names.setdefault(name, {"families": defaultdict(set), "ips": {}, "first": day, "last": day})
                        n["families"][slug].add(spec["family"])
                        seen = n["ips"].setdefault(d["ip"]["dest"], [day, day])
                        seen[0], seen[1] = min(seen[0], day), max(seen[1], day)
                        n["first"], n["last"] = min(n["first"], day), max(n["last"], day)
                    h = agg[d["ip"]["dest"]]
                    h["families"][slug].add(spec["family"])
                    port = (d.get("tcp") or {}).get("dest")
                    if port is not None:
                        h["ports"][slug].add(port)
                    h["days"][slug].add(day)
                    h["first"], h["last"] = min(h["first"], day), max(h["last"], day)
                    if _title(d):
                        h["titles"].add(_title(d))
                    for k in ("asn", "organization", "country"):
                        if d["ip"].get(k):
                            h["org" if k == "organization" else k] = d["ip"][k]
    only = 0
    for ip, a in agg.items():
        if ip in decoys:
            continue
        try:  # the external source carries a few placeholder addresses (0.0.0.0, private ranges)
            if not ipaddress.ip_address(ip).is_global:
                continue
        except ValueError:
            continue
        if any(len(p) >= EXTERNAL_DECOY_PORTS for p in a["ports"].values()):
            decoys.add(ip)
            continue
        h = hosts.get(ip)
        fams = {t: set(f) for t, f in a["families"].items()}
        if h is not None:
            for t, f in h["families"].items():
                fams.setdefault(t, set()).update(f)
        levels = _levels(fams)
        if not levels:
            continue
        if h is not None and "_days_onyphe" not in h:
            h["_days_onyphe"] = sorted({d for days in h["days"].values() for d in days})
        if h is None:
            only += 1
            h = hosts[ip] = {"ip": ip, "_days_onyphe": [], "asn": a["asn"], "org": a["org"], "country": a["country"],
                             "first_seen": a["first"], "last_seen": a["last"], "kind": network_kind(a["org"], set()),
                             "sources": [], "domains": [], "tools": {}, "families": {}, "ports": {}, "titles": [], "days": {}}
        h["sources"].append("external")
        h["_days_external"] = sorted({d for days in a["days"].values() for d in days})
        h["first_seen"], h["last_seen"] = min(h["first_seen"], a["first"]), max(h["last_seen"], a["last"])
        h["titles"] = sorted(set(h["titles"]) | a["titles"])[:8]
        for slug, level in levels.items():
            if h["tools"].get(slug) != "confirmed":
                h["tools"][slug] = level
            h["families"][slug] = sorted(fams[slug])
            h["ports"][slug] = sorted(set(h["ports"].get(slug, [])) | a["ports"].get(slug, set()))
            h["days"][slug] = sorted(set(h["days"].get(slug, [])) | a["days"].get(slug, set()))
    for name, n in names.items():
        levels = _levels(n["families"])
        ips = sorted(ip for ip in n["ips"] if ip in hosts and ip not in decoys)
        if not levels or not ips or domains is None:
            continue
        rec = domains.get(name)
        if rec is None:
            rec = domains[name] = {"name": name, "tools": {}, "ips": [], "first_seen": n["first"], "last_seen": n["last"],
                                   "behind_cdn": False, "ip_seen": {}}
        rec["ips"] = sorted(set(rec["ips"]) | set(ips))
        for ip in ips:  # when this name was seen on each IP: a name that moves keeps both periods
            old = rec["ip_seen"].setdefault(ip, {"first": n["ips"][ip][0], "last": n["ips"][ip][1], "sources": []})
            old["first"], old["last"] = min(old["first"], n["ips"][ip][0]), max(old["last"], n["ips"][ip][1])
            old["sources"] = sorted(set(old["sources"]) | {"external"})
        rec["first_seen"], rec["last_seen"] = min(rec["first_seen"], n["first"]), max(rec["last_seen"], n["last"])
        rec["behind_cdn"] = rec["behind_cdn"] or any(hosts[ip]["kind"] == "cdn" for ip in ips)
        for slug, level in levels.items():
            if rec["tools"].get(slug) != "confirmed":
                rec["tools"][slug] = level
        for ip in ips:
            if all(x["name"] != name for x in hosts[ip]["domains"]):
                hosts[ip]["domains"].append({"name": name, "tools": dict(rec["tools"])})
                hosts[ip]["domains"].sort(key=lambda x: x["name"])
    return only


def domains(raw: Path, hosts: dict[str, dict[str, Any]], decoys: set[str]) -> dict[str, dict[str, Any]]:
    """Classify the host names of ctiurl and attach them to their IPs.

    ctiurl is keyed by name: it reaches instances that sit behind a CDN, which an
    IP scan cannot see. Updates ``hosts`` in place (new IPs are added, key ``domains``
    is filled) and returns {name: domain record}.
    """
    names: dict[str, dict[str, Any]] = {}
    for d, slug, family in _matches(raw / "ctiurl", ctiurl=True):
        ip = d["ip"]["dest"]
        vendor = tools()[slug].get("vendor_domains", [])
        if _is_decoy(d):
            decoys.add(ip)
        day = _day(d)
        for name in _list((d.get("http") or {}).get("hostname")):
            name = str(name).lower().rstrip(".")
            if not name or name.replace(".", "").isdigit() or ":" in name:
                continue  # an IP literal is not a name
            if any(name == v or name.endswith("." + v) for v in vendor):
                continue  # the vendor own site is not an exposed instance
            n = names.setdefault(name, {"families": defaultdict(set), "ips": {}, "first": "9999", "last": "0000", "ports": defaultdict(set)})
            n["families"][slug].add(family)
            n["first"], n["last"] = min(n["first"], day or n["first"]), max(n["last"], day)
            port = (d.get("tcp") or {}).get("dest")
            if port is not None:
                n["ports"][slug].add(port)
            m = n["ips"].setdefault(ip, {"asn": None, "org": None, "country": None, "tags": set(), "first": "9999", "last": "0000"})
            m["first"], m["last"] = min(m["first"], day or m["first"]), max(m["last"], day)
            for k in ("asn", "organization", "country"):
                if d["ip"].get(k):
                    m["org" if k == "organization" else k] = d["ip"][k]
            m["tags"].update(str(x) for x in _list(d.get("tag")))

    out: dict[str, dict[str, Any]] = {}
    for name, n in names.items():
        levels = _levels(n["families"])
        ips = sorted(ip for ip in n["ips"] if ip not in decoys)
        if not levels or not ips:
            continue
        kinds = {ip: network_kind(n["ips"][ip]["org"], n["ips"][ip]["tags"]) for ip in ips}
        out[name] = {"name": name, "tools": levels, "ips": ips, "first_seen": n["first"], "last_seen": n["last"],
                     "behind_cdn": any(k == "cdn" for k in kinds.values()),
                     "ip_seen": {ip: {"first": n["ips"][ip]["first"], "last": n["ips"][ip]["last"], "sources": ["ctiurl"]} for ip in ips}}
        for ip in ips:
            m = n["ips"][ip]
            h = hosts.get(ip)
            if h is None:
                h = hosts[ip] = {"ip": ip, "asn": m["asn"], "org": m["org"], "country": m["country"],
                                 "first_seen": n["first"], "last_seen": n["last"], "kind": kinds[ip], "sources": [],
                                 "domains": [], "tools": {}, "families": {}, "ports": {}, "titles": [], "days": {}}
            if "ctiurl" not in h["sources"]:
                h["sources"].append("ctiurl")
            h["domains"].append({"name": name, "tools": levels})
            h["first_seen"], h["last_seen"] = min(h["first_seen"], n["first"]), max(h["last_seen"], n["last"])
            for slug, level in levels.items():
                if h["tools"].get(slug) != "confirmed":
                    h["tools"][slug] = level
                h["families"][slug] = sorted(set(h["families"].get(slug, [])) | n["families"][slug])
                h["ports"][slug] = sorted(set(h["ports"].get(slug, [])) | n["ports"][slug])
                h["days"][slug] = sorted(set(h["days"].get(slug, [])) | {n["last"], n["first"]})
    for h in hosts.values():
        h["domains"].sort(key=lambda x: x["name"])
    return out
