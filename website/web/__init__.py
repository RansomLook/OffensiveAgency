"""offensive.agency public website. Read-only: every page is built from Valkey."""
from __future__ import annotations

import csv
import io
import ipaddress
import re
import threading
import time
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from typing import Any

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, send_from_directory, url_for
from werkzeug.security import safe_join

from agentlook import stats as stats_mod
from agentlook import store
from agentlook.db import ping
from agentlook.default.config import get_config
from agentlook.signatures import load_clusters, load_networks, load_sigs, tools
from agentlook.signatures import CATEGORIES, TRACE_LABELS, catalog, category, load_graphs, profile

from . import api as api_v1
from . import rules as rules_mod
from . import graph_api  # noqa: F401  (declares the /api/v1/graph endpoints on the same blueprint)
from .charts import bars, color, lines, mix, spark, total

VERSION = "1.0.0"
PAGE = 100

app = Flask(__name__)
app.jinja_env.globals.update(bars=bars, lines=lines, mix=mix, spark=spark, sum_series=total, color=color)


def _fresh(day: str, ref: str | None) -> str:
    """CSS suffix for a last-seen date: hot (ref day or the day before), warm (active window), cold."""
    try:
        age = (date.fromisoformat(ref or "") - date.fromisoformat(day)).days
    except (TypeError, ValueError):
        return "cold"
    return "hot" if age <= 1 else "warm" if age < stats_mod.ACTIVE_DAYS else "cold"


app.jinja_env.globals.update(fresh=_fresh, category=category, categories=CATEGORIES)
app.jinja_env.filters["n"] = lambda v: f"{v:,}" if isinstance(v, int) else v


CACHE_TTL = 60          # seconds between two looks at the collection stamp, by each worker
PAGE_MAX_AGE = 300      # the data changes once a day: let browsers and proxies keep pages 5 minutes
_cache: dict[tuple[str, str | None], tuple[str, list[dict[str, Any]]]] = {}
_records: dict[str, Any] = {"stamp": None, "by_ip": {}}
_cache_lock = threading.Lock()  # the workers run several threads: one rebuild at a time


def _record_index(stamp: str) -> dict[str, dict[str, Any]]:
    """Every host record of the current collection, read once per worker. The lists of every agent and window
    point into it, so that a record is held once in memory and not once per list."""
    if _records["stamp"] != stamp:
        _records.update(stamp=None, by_ip={})  # let the previous collection go before reading the new one
        _, hosts = store.latest("hosts", None, 0, 100000)
        _records.update(stamp=stamp, by_ip={h["ip"]: h for h in hosts})
    return _records["by_ip"]


def _hosts_of(key: str, since: str | None) -> list[dict[str, Any]]:
    """Every host of a zset, most recent first, cached: a public page must not read
    thousands of records from the store on each view. The data changes with a collection,
    so a list is kept until the collection stamp moves, not for a fixed time."""
    stamp = _data_stamp()
    hit = _cache.get((key, since))
    if hit and stamp and hit[0] == stamp:
        return hit[1]
    if not stamp:  # store unreachable or empty: no cache, as before
        return store.latest(key, since, 0, 100000)[1]
    with _cache_lock:
        hit = _cache.get((key, since))
        if hit and hit[0] == stamp:
            return hit[1]
        for k in [k for k, v in _cache.items() if v[0] != stamp]:  # lists of the previous collection
            del _cache[k]
        if len(_cache) > 256:  # one entry per agent and window: never reached in normal use
            _cache.clear()
        by_ip = _record_index(stamp)
        ips = store.ordered_ips(key, since)
        missing = [ip for ip in ips if ip not in by_ip]
        if missing:  # beyond the first 100000, or written after the index was read
            by_ip.update((h["ip"], h) for h in store.get_hosts(missing))
        hosts = [by_ip[ip] for ip in ips if ip in by_ip]
        _cache[(key, since)] = (stamp, hosts)
        return hosts


@app.after_request
def harden(resp: Response) -> Response:
    resp.headers["Content-Security-Policy"] = ("default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
                                               "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if "Access-Control-Allow-Origin" not in resp.headers:  # the public API stays readable from other sites
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if resp.status_code == 200 and request.method == "GET" and "Cache-Control" not in resp.headers:
        resp.headers["Cache-Control"] = f"public, max-age={PAGE_MAX_AGE}"
    return resp


@app.route("/favicon.ico")
def favicon() -> Response:
    return send_from_directory(app.static_folder or "static", "img/favicon-32.png", mimetype="image/png", max_age=86400)


@app.route("/robots.txt")
def robots() -> Response:
    return Response(f"User-agent: *\nAllow: /\nSitemap: {api_v1.SITE}/sitemap.xml\n", mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap() -> Response:
    """The pages worth indexing: sections, one page per agent and per cluster. Host pages are left out."""
    paths = [url_for(e) for e in ("index", "agents", "clusters_index", "stats", "world_map", "graph_page", "rules_page", "rules_guide", "about", "api_docs")]
    paths += [url_for("agent", slug=slug) for slug in sorted({**catalog(), **tools()})]
    paths += [url_for("cluster", slug=slug) for slug in sorted(load_clusters())]
    last = (_summary() or {}).get("ref_day")
    stamp = f"<lastmod>{last}</lastmod>" if last else ""
    body = "".join(f"<url><loc>{api_v1.SITE}{p}</loc>{stamp}</url>\n" for p in paths)
    return Response('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + body + "</urlset>\n",
                    mimetype="application/xml")


@app.route("/.well-known/security.txt")
def security_txt() -> Response:
    """RFC 9116. Off until ``security_contact`` (a mailto: or https: address) is set in config/generic.json."""
    contact = str(get_config("generic", "security_contact", quiet=True) or "").strip()
    if not contact.startswith(("mailto:", "https://")):
        abort(404)
    expires = (datetime.now(timezone.utc) + timedelta(days=180)).strftime("%Y-%m-%dT00:00:00Z")
    return Response(f"Contact: {contact}\nExpires: {expires}\nPreferred-Languages: en, fr\n"
                    f"Canonical: {api_v1.SITE}/.well-known/security.txt\n", mimetype="text/plain")


@app.context_processor
def inject() -> dict[str, Any]:
    up = ping()
    ref_day = (store.summary() or {}).get("ref_day") if up else None
    return {"version": VERSION, "cache_up": up, "tools": tools(), "clusters": load_clusters(), "kinds": load_networks()["kinds"],
            "social_url": str(get_config("generic", "social_url", quiet=True) or ""), "rules_archive": rules_mod.ARCHIVE, "site": api_v1.SITE,
            "source_url": api_v1.SOURCE,
            "ref_day": ref_day, **_collected(ref_day)}


def _collected(ref_day: str | None) -> dict[str, str]:
    """Time of the last collection, so two pages read on the same day can be told apart when a collection ran in between.

    ``collected`` is the full UTC time; ``collected_short`` drops the date when it is the day of the data."""
    try:
        t = datetime.fromisoformat(_data_stamp().split("#", 1)[0]).astimezone(timezone.utc)
    except (TypeError, ValueError):
        return {"collected": "", "collected_short": ""}
    day, hm = t.strftime("%Y-%m-%d"), t.strftime("%H:%M")
    return {"collected": f"{day} {hm} UTC", "collected_short": f"{hm} UTC" if day == ref_day else f"{day} {hm} UTC"}


def _summary() -> dict[str, Any]:
    return store.summary() if ping() else {}


def _valid_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        abort(404)


def _filter(hosts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # several countries may be given, comma or space separated, as in the graph filters
    countries = {c for c in re.split(r"[\s,]+", request.args.get("country", "").upper()) if c}
    q = request.args.get("q", "").strip().lower()
    level, kind = request.args.get("level", ""), request.args.get("kind", "")
    out = []
    for h in hosts:
        if countries and h["country"] not in countries:
            continue
        if level and level not in h["tools"].values():
            continue
        if request.args.get("c2") and not h["c2"]:
            continue
        if request.args.get("multi") and len(h["tools"]) < 2:
            continue
        if kind and h.get("kind") != kind:
            continue
        if request.args.get("domain") and not h["domains"]:
            continue
        if q and q not in h["ip"] and q not in (h["org"] or "").lower() and q not in (h["asn"] or "").lower() \
                and not any(q in d["name"] for d in h["domains"]):
            continue
        out.append(h)
    return out


def _listing(key: str) -> dict[str, Any]:
    """Hosts of one zset for the active window, filtered and paginated."""
    s = _summary()
    if not s:
        return {"rows": [], "total": 0, "page": 1, "pages": 1, "s": s}
    scope = request.args.get("scope", "active")
    since = s["active_since"] if scope == "active" else None
    hosts = _filter(_hosts_of(key, since))
    page = max(1, request.args.get("page", 1, type=int))
    pages = max(1, (len(hosts) + PAGE - 1) // PAGE)
    return {"rows": hosts[(page - 1) * PAGE: page * PAGE], "total": len(hosts), "page": min(page, pages), "pages": pages, "s": s, "scope": scope}


@app.route("/")
def index() -> str:
    return render_template("index.html", **_listing("hosts"))


@app.route("/stats")
def stats() -> str:
    return render_template("stats.html", s=_summary())


@app.route("/agents")
def agents() -> str:
    s = _summary()
    stats = (s or {}).get("tools", {})
    order = sorted(tools(), key=lambda k: (-stats.get(k, {}).get("active", 0), -stats.get(k, {}).get("total", 0), tools()[k]["name"].lower()))
    seen = [k for k in order if stats.get(k, {}).get("active", 0)]
    # A coverage note is shown on the card while its date is inside the "new" window, so that
    # a jump of new IPs is read as a wider fingerprint and not as a wave of deployments.
    last = (s.get("days") or [""])[-1] if s else ""
    since = (date.fromisoformat(last) - timedelta(days=7)).isoformat() if last else "9999"
    widened = {k: c[-1] for k in order if (c := profile(k).get("coverage")) and c[-1]["date"] >= since}
    # Vulnerability research agents reviewed from their source get their own section; those with a console
    # online stay with the tracked agents and are only named there.
    research = {k: t for k, t in catalog().items() if category(k) == "vulnerability-research"}
    reviewed = {k: t for k, t in catalog().items() if k not in research}
    research_tracked = sorted((k for k in tools() if category(k) == "vulnerability-research"), key=lambda k: tools()[k]["name"].lower())
    return render_template("agents.html", s=s, catalog=reviewed, research=research, research_tracked=research_tracked, seen=seen,
                           quiet=[k for k in order if k not in seen], widened=widened, trend={k: _trend(s, k) for k in seen})


def _trend(s: dict[str, Any], slug: str) -> dict[str, Any] | None:
    """Active IPs of one agent over the last seven complete days, against the seven days before.

    Both counts use the window of the curves (complete days only), so they can differ a little from the
    active figure of the card, which includes the day in progress. None until a collection has built the series."""
    days, series = s.get("days7") or [], ((s.get("tools") or {}).get(slug) or {}).get("active7") or []
    if len(series) != len(days) or len(series) < 8:
        return None
    now, before = series[-1], series[-8]
    pct = round(100 * (now - before) / before) if before else None
    return {"now": now, "before": before, "day": days[-1], "day_before": days[-8], "pct": pct,
            "dir": "up" if now > before else "down" if now < before else "flat"}


@app.route("/agent/<slug>")
def agent(slug: str) -> str:
    if slug in catalog():
        return render_template("agent.html", slug=slug, tool=catalog()[slug], tracked=False, profile=profile(slug),
                               trace_labels=TRACE_LABELS, s=_summary(), graphs=load_graphs().get(slug, []), rules=rules_mod.for_agent(slug),
                               rules_total=rules_mod.total(rules_mod.for_agent(slug)))
    if slug not in tools():
        abort(404)
    return render_template("agent.html", slug=slug, tool=tools()[slug], device_tag=load_sigs()["device_tag"], profile=profile(slug),
                           tracked=True, trace_labels=TRACE_LABELS, graphs=load_graphs().get(slug, []), rules=rules_mod.for_agent(slug),
                           rules_total=rules_mod.total(rules_mod.for_agent(slug)), **_listing(f"tool:{slug}"))


@app.route("/agent/<slug>/suricata.rules")
def agent_suricata(slug: str) -> Response:
    """The Suricata rules of one agent, cut from rules/suricata/offensive-agency.rules."""
    body = rules_mod.suricata_of(slug) if slug in catalog() or slug in tools() else None
    if body is None:
        abort(404)
    return Response(body, mimetype="text/plain")


@app.route("/agent/<slug>/rules.zip")
def agent_rules_zip(slug: str) -> Response:
    """Every rule of one agent (Suricata, Sigma, YARA) and the README, in one zip."""
    body = rules_mod.agent_archive(slug) if slug in catalog() or slug in tools() else None
    if body is None:
        abort(404)
    return Response(body, mimetype="application/zip",
                    headers={"Content-Disposition": f"attachment; filename=offensive-agency-rules-{slug}.zip"})


@app.route("/host/<ip>")
def host(ip: str) -> str:
    ip = _valid_ip(ip)
    h = store.get_host(ip) if ping() else None
    if not h:
        abort(404)
    names = {d["name"]: store.get_domain(d["name"]) for d in h["domains"]}
    return render_template("host.html", h=h, services=store.get_services(ip), fp_domains=store.fp_domains(),
                           domain_wl={n: (d or {}).get("warninglists", []) for n, d in names.items()})


@app.route("/clusters")
def clusters_index() -> str:
    s = _summary()
    counts = (s or {}).get("clusters") or {}
    # most hosts first, as on the statistics page; the YAML order is only the order of writing
    order = sorted(load_clusters().items(), key=lambda kv: (-counts.get(kv[0], 0), kv[1]["name"].lower()))
    return render_template("clusters.html", s=s, ordered=order)


@app.route("/cluster/<slug>")
def cluster(slug: str) -> str:
    if slug not in load_clusters():
        abort(404)
    hosts = store.get_hosts(store.cluster_ips(slug)) if ping() else []
    hosts.sort(key=lambda h: h["last_seen"], reverse=True)
    s = _summary()
    since = s.get("active_since", "9999")
    return render_template("cluster.html", slug=slug, c=load_clusters()[slug], rows=hosts, s=s,
                           active=sum(1 for h in hosts if h["last_seen"] >= since),
                           countries=Counter(h["country"] or "??" for h in hosts).most_common(10),
                           orgs=Counter(h["org"] or "unknown" for h in hosts).most_common(10))


@app.route("/map")
def world_map() -> str:
    s = _summary()
    order = sorted(tools(), key=lambda a: -s["tools"].get(a, {}).get("active", 0)) if s else list(tools())
    return render_template("map.html", s=s, agent_list=[{"slug": a, "name": tools()[a]["name"], "color": color(a)} for a in order])


@app.route("/graph")
def graph_page() -> str:
    from agentlook import graph as graph_model
    return render_template("graph.html", s=_summary(), entity_types=graph_model.ENTITY_TYPES, relation_types=graph_model.RELATION_TYPES,
                           confidence=graph_model.CONFIDENCE, default_types=graph_api.DEFAULT_TYPES,
                           limits={"nodes": graph_api.DEFAULT_NODES, "max_nodes": graph_api.MAX_NODES, "depth": graph_api.MAX_DEPTH,
                                   "max_batch": graph_api.MAX_BATCH})


@app.route("/graph/classic")
def graph_classic() -> str:
    from agentlook import graph as graph_model
    return render_template("graph_classic.html", s=_summary(), entity_types=graph_model.ENTITY_TYPES, relation_types=graph_model.RELATION_TYPES,
                           confidence=graph_model.CONFIDENCE, default_types=graph_api.DEFAULT_TYPES,
                           through=graph_api.DEFAULT_THROUGH,
                           limits={"nodes": graph_api.DEFAULT_NODES, "max_nodes": graph_api.MAX_NODES, "depth": graph_api.MAX_DEPTH,
                                   "batch": graph_api.DEFAULT_BATCH, "max_batch": graph_api.MAX_BATCH, "hops": graph_api.DEFAULT_HOPS,
                                   "max_hops": graph_api.MAX_HOPS, "paths": graph_api.DEFAULT_PATHS, "window": graph_api.DIFF_WINDOW})


@app.route("/about")
def about() -> str:
    return render_template("about.html", s=_summary(), meta=store.meta() if ping() else {}, active_days=stats_mod.ACTIVE_DAYS)


@app.route("/rules")
def rules_page() -> str:
    data, names = rules_mod.load(), {**catalog(), **tools()}
    rows = sorted(((slug, names[slug]["name"], bucket) for slug, bucket in data["agents"].items() if slug in names), key=lambda r: r[1].lower())
    return render_template("rules.html", rows=rows, other=data["other"], counts=data["counts"], total=rules_mod.total,
                           suricata_file=rules_mod.SURICATA, archive=rules_mod.ARCHIVE)


# Where the events of each Sigma log source usually come from, for the guide. Sources not listed get no hint.
SIGMA_WHERE = {
    "process_creation": "EDR, Sysmon on Windows, auditd or Sysmon for Linux",
    "webserver": "access logs of web servers, reverse proxies and load balancers",
    "proxy": "web proxy or secure web gateway",
    "file_event": "EDR, Sysmon, auditd",
    "dns": "logs of your DNS resolvers",
    "dns_query": "Sysmon (DNS queries of a process)",
    "network_connection": "EDR, Sysmon, auditd",
    "security": "Windows Security event log",
    "system": "Windows System event log",
    "ps_script": "PowerShell script block logging",
    "audit": "Kubernetes API audit log",
    "cloudtrail": "AWS CloudTrail",
    "firewall": "firewall logs",
    "conn": "Zeek conn.log",
    "http": "Zeek http.log",
}


@app.route("/rules/guide")
def rules_guide() -> str:
    """How to load the rules into Suricata, a SIEM (through Sigma) and YARA, and how to use the IP feeds."""
    data = rules_mod.load()
    return render_template("rules_guide.html", counts=data["counts"], yara_files=sum(len(b["yara"]) for b in [*data["agents"].values(), data["other"]]),
                           sources=rules_mod.sigma_sources(), where=SIGMA_WHERE, suricata_file=rules_mod.SURICATA, archive=rules_mod.ARCHIVE)


@app.route("/rules/<path:name>")
def rules_file(name: str) -> Response:
    """The published rule files, as text, and all of them in one zip. Nothing outside rules/ and no other kind of file."""
    if name == rules_mod.ARCHIVE:
        return Response(rules_mod.archive(), mimetype="application/zip",
                        headers={"Content-Disposition": f"attachment; filename={rules_mod.ARCHIVE}"})
    path = safe_join(str(rules_mod.rules_dir()), name)
    if not path or not name.endswith(tuple(rules_mod.SUFFIXES)):
        abort(404)
    try:
        with open(path, encoding="utf-8") as f:
            body = f.read()
    except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
        abort(404)
    return Response(body, mimetype="text/plain")


# ── exports ──────────────────────────────────────────────────────────────
def _export_hosts() -> list[dict[str, Any]]:
    s = _summary()
    tool = request.args.get("tool", "")
    if tool and tool not in tools():
        abort(400)
    if not s:
        return []
    since = None if request.args.get("scope") == "all" else s["active_since"]
    return _filter(_hosts_of(f"tool:{tool}" if tool else "hosts", since))


@app.route("/api/ips.txt")
def api_ips() -> Response:
    return Response("".join(h["ip"] + "\n" for h in _export_hosts()), mimetype="text/plain")


@app.route("/api/domains.txt")
def api_domains() -> Response:
    s = _summary()
    tool = request.args.get("tool", "")
    if tool and tool not in tools():
        abort(400)
    since = None if request.args.get("scope") == "all" or not s else s["active_since"]
    rows = store.get_domains(since, tool) if s else []
    return Response("".join(d["name"] + "\n" for d in rows), mimetype="text/plain")


@app.route("/api/hosts.json")
def api_hosts() -> Response:
    return jsonify(_export_hosts())


@app.route("/api/hosts.csv")
def api_csv() -> Response:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ip", "tools", "levels", "network", "domains", "asn", "org", "country", "first_seen", "last_seen", "c2", "clusters"])
    for h in _export_hosts():
        w.writerow([h["ip"], "|".join(h["tools"]), "|".join(h["tools"].values()), h.get("kind", ""),
                    "|".join(d["name"] for d in h["domains"]), h["asn"], h["org"], h["country"],
                    h["first_seen"], h["last_seen"], "|".join(h["c2"]), "|".join(h["clusters"])])
    return Response(buf.getvalue(), mimetype="text/csv")


@app.route("/api/host/<ip>")
def api_host(ip: str) -> Response:
    ip = _valid_ip(ip)
    h = store.get_host(ip) if ping() else None
    if not h:
        abort(404)
    return jsonify({**h, "services": store.get_services(ip)})


@app.route("/api/stats.json")
def api_stats() -> Response:
    return jsonify(_summary())


_stamp: list[Any] = [0.0, ""]


def _data_stamp() -> str:
    """Identifier of the current data, for the caches and the ETag of API answers: the collection time, then the
    time of the last tagging with the MISP warning lists, which can run between two collections."""
    now = time.monotonic()
    if now - _stamp[0] > CACHE_TTL or not _stamp[1]:
        m = store.meta() if ping() else {}
        _stamp[:] = [now, m.get("last_ingest", "") + ("#" + m["annotated_at"] if m.get("annotated_at") else "")]
    return _stamp[1]


api_v1.register(app, hosts_of=_hosts_of, summary=_summary, stamp=_data_stamp)


@app.route("/api")
def api_docs() -> str:
    groups: dict[str, list[dict[str, Any]]] = {}
    for e in api_v1.ENDPOINTS:
        groups.setdefault(e["tag"], []).append(e)
    return render_template("api.html", groups=groups, params=api_v1.PARAMS, api_version=api_v1.API_VERSION,
                           limits={"page": api_v1.MAX_LIMIT, "indicators": api_v1.MAX_INDICATORS}, s=_summary(), base=api_v1.SITE)


@app.errorhandler(404)
def not_found(_e: Exception) -> Any:
    if request.path.startswith("/api/"):
        return api_v1.error_response(404, "not_found", "No such endpoint. See /api for the documentation.")
    return render_template("404.html"), 404


@app.errorhandler(405)
def bad_method(_e: Exception) -> Any:
    return api_v1.error_response(405, "method_not_allowed", "Method not allowed on this endpoint.")


@app.errorhandler(413)
def too_large(_e: Exception) -> Any:
    return api_v1.error_response(413, "too_large", "Request body over 2 MB.")


@app.errorhandler(500)
def server_error(e: Exception) -> Any:
    if request.path.startswith("/api/"):
        return api_v1.error_response(500, "server_error", "Internal error. Please try again later.")
    return e
