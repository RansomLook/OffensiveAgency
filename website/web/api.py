"""Public JSON API, version 1. Read-only, no key, built from the same store as the pages.

Every endpoint is declared with ``@route``: the declaration feeds the URL map, the
parameter check, the OpenAPI document and the HTML documentation, so the four cannot drift.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import uuid
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode
from xml.sax.saxutils import escape

from flask import Blueprint, Response, jsonify, request

from agentlook import stats as stats_mod
from agentlook import store
from agentlook.signatures import CATEGORIES, catalog, category, load_clusters, load_networks, load_sigs, profile, tools

API_VERSION = "1.0.0"
SITE = "https://www.offensive.agency"
SOURCE = "https://github.com/RansomLook/OffensiveAgency"
ATTRIBUTION = "Data by ONYPHE (https://www.onyphe.io), published by offensive.agency. Free to use, please credit both."
DEFAULT_LIMIT, MAX_LIMIT = 100, 10000
MAX_INDICATORS = 10000          # per bulk lookup
MAX_CIDRS = 200                 # per bulk lookup, each one scans every host
NS = uuid.UUID("6f1f3c2e-8f0e-5d43-9f3a-0ffe45a9e001")  # namespace of the deterministic STIX and MISP identifiers

bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")
ENDPOINTS: list[dict[str, Any]] = []

# Injected by the web application: cached host list, cached summary, store health.
_deps: dict[str, Callable[..., Any]] = {}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


# ── parameters ───────────────────────────────────────────────────────────
# name -> (type, description, example)
PARAMS: dict[str, tuple[str, str, str]] = {
    "scope": ("active|all", "active = seen in the last 7 days (default), all = whole history.", "all"),
    "agent": ("list", "Agent slugs, comma separated. A host matches when it runs any of them.", "artex,pentagi"),
    "level": ("confirmed|probable", "Detection level (of the agents given in `agent`, or of any agent).", "confirmed"),
    "country": ("list", "ISO 3166 two-letter country codes.", "US,DE"),
    "asn": ("list", "Autonomous system numbers, with or without the AS prefix.", "AS16276,24940"),
    "org": ("string", "Text contained in the hoster name, case insensitive.", "tencent"),
    "kind": ("list", "Network type: hosting, cloud, cdn.", "hosting,cloud"),
    "cluster": ("list", "Cluster slugs.", "antifox"),
    "c2": ("boolean", "1 = only hosts that also run a command and control server, 0 = only hosts that do not.", "1"),
    "c2_name": ("list", "Command and control framework names, case insensitive.", "Cobalt Strike"),
    "multi": ("boolean", "1 = only hosts running two agents or more.", "1"),
    "has_domain": ("boolean", "1 = only hosts with at least one domain name.", "1"),
    "port": ("list", "Ports the agent answers on.", "443,8443"),
    "cidr": ("list", "Networks in CIDR notation. A host matches when it is inside any of them.", "49.51.0.0/16"),
    "source": ("ctiscan|ctiurl|external", "What saw the host: an ONYPHE category, or external for data that does not come from ONYPHE.", "ctiurl"),
    "q": ("string", "Text contained in the IP, the hoster, the ASN or a domain name.", "hetzner"),
    "new": ("boolean", "1 = only hosts first seen inside the active window.", "1"),
    "first_seen_from": ("date", "First seen on or after this day (YYYY-MM-DD).", "2026-11-15"),
    "first_seen_to": ("date", "First seen on or before this day.", "2026-11-22"),
    "last_seen_from": ("date", "Last seen on or after this day.", "2026-11-20"),
    "last_seen_to": ("date", "Last seen on or before this day.", "2026-11-22"),
    "sort": ("last_seen|first_seen|ip|country|asn", "Sort key. Default last_seen.", "first_seen"),
    "order": ("desc|asc", "Sort order. Default desc.", "asc"),
    "limit": ("integer", f"Page size, 1 to {MAX_LIMIT}. Default {DEFAULT_LIMIT}.", "500"),
    "offset": ("integer", "Number of records to skip.", "500"),
    "fields": ("list", "Top-level keys to keep in each record.", "ip,agents,last_seen"),
    "by": ("list", "Facets to count: agent, level, country, asn, org, kind, port, c2, cluster, first_seen, last_seen.", "country,asn"),
    "top": ("integer", "Number of values returned per facet, 1 to 1000. Default 20.", "50"),
    "since": ("date", "Reference day (YYYY-MM-DD).", "2026-11-15"),
    "indicators": ("list", "IPs, CIDR networks or domain names, comma separated (GET, 100 at most).", "49.51.141.166,artex.h1xx.net"),
    "from": ("date", "First day of the period (YYYY-MM-DD). Default: first day of the history.", "2026-11-01"),
    "to": ("date", "Last day of the period. Default: most recent day.", "2026-11-22"),
    "tracked": ("boolean", "1 = only the agents tracked online, 0 = only those reviewed but not seen online.", "1"),
    "category": ("attack|vulnerability-research", "attack = agents that work against running systems over the network; "
                 "vulnerability-research = agents that find and prove flaws in software their operator holds.", "vulnerability-research"),
    "include_cdn": ("boolean", "1 = keep shared CDN fronts in the feed. They are left out by default: blocking one blocks thousands of unrelated sites.", "1"),
}
HOST_FILTERS = ("scope", "agent", "level", "country", "asn", "org", "kind", "cluster", "c2", "c2_name", "multi", "has_domain",
                "port", "cidr", "source", "q", "new", "first_seen_from", "first_seen_to", "last_seen_from", "last_seen_to")
SORTING = ("sort", "order")
PAGING = ("limit", "offset")


def route(path: str, summary: str, tag: str, params: tuple[str, ...] = (), methods: tuple[str, ...] = ("GET",),
          example: str = "", description: str = "") -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        ENDPOINTS.append({"path": path, "summary": summary, "tag": tag, "params": params, "methods": methods,
                          "example": example or f"/api/v1{path}", "description": description, "name": fn.__name__})
        fn._params = frozenset(params)  # type: ignore[attr-defined]
        return bp.route(path, methods=list(methods))(fn)
    return deco


def _bool(name: str) -> bool | None:
    v = request.args.get(name)
    if v is None or v == "":
        return None
    if v.lower() in ("1", "true", "yes"):
        return True
    if v.lower() in ("0", "false", "no"):
        return False
    raise ApiError(400, "bad_parameter", f"{name}: expected 1 or 0, got {v!r}")


def _list(name: str) -> list[str]:
    return [x.strip() for x in request.args.get(name, "").split(",") if x.strip()]


def _day(name: str) -> str | None:
    v = request.args.get(name)
    if not v:
        return None
    try:
        return date.fromisoformat(v).isoformat()
    except ValueError:
        raise ApiError(400, "bad_parameter", f"{name}: expected a day as YYYY-MM-DD, got {v!r}") from None


def _int(name: str, default: int, low: int, high: int) -> int:
    v = request.args.get(name)
    if v is None or v == "":
        return default
    try:
        n = int(v)
    except ValueError:
        raise ApiError(400, "bad_parameter", f"{name}: expected an integer, got {v!r}") from None
    if not low <= n <= high:
        raise ApiError(400, "bad_parameter", f"{name}: must be between {low} and {high}")
    return n


def _choice(name: str, allowed: tuple[str, ...], default: str) -> str:
    v = request.args.get(name) or default
    if v not in allowed:
        raise ApiError(400, "bad_parameter", f"{name}: expected one of {', '.join(allowed)}, got {v!r}")
    return v


def _known(name: str, values: list[str], allowed: Any) -> None:
    bad = [v for v in values if v not in allowed]
    if bad:
        raise ApiError(400, "bad_parameter", f"{name}: unknown value {', '.join(bad)}. Known: {', '.join(sorted(allowed))}")


# ── data access ──────────────────────────────────────────────────────────
def _summary() -> dict[str, Any]:
    s = _deps["summary"]()
    if not s:
        raise ApiError(503, "store_unavailable", "The data store is unavailable or empty.")
    return s


def _all_hosts() -> list[dict[str, Any]]:
    return _deps["hosts_of"]("hosts", None)


_index: dict[str, Any] = {"src": None, "by_ip": {}, "num": {}}


def _idx() -> dict[str, Any]:
    """IP -> host and IP -> integer, rebuilt when the cached host list is replaced."""
    hosts = _all_hosts()
    if _index["src"] is not hosts:
        _index.update(src=hosts, by_ip={h["ip"]: h for h in hosts},
                      num={h["ip"]: ipaddress.ip_address(h["ip"]) for h in hosts})
    return _index


_dom_cache: dict[str, Any] = {"src": None, "rows": []}


def _domains() -> list[dict[str, Any]]:
    hosts = _all_hosts()  # same lifetime as the host cache
    if _dom_cache["src"] is not hosts:
        _dom_cache.update(src=hosts, rows=store.get_domains(None))
    return _dom_cache["rows"]


def _asn(v: str) -> str:
    v = v.upper()
    return v if v.startswith("AS") else "AS" + v


def host_filter(s: dict[str, Any], default_scope: str = "active") -> Callable[[dict[str, Any]], bool]:
    """Build the predicate of the host filters found in the query string."""
    scope = _choice("scope", ("active", "all"), default_scope)
    agents = _list("agent")
    _known("agent", agents, tools())
    level = request.args.get("level") or ""
    if level:
        _choice("level", ("confirmed", "probable"), "")
    countries = {c.upper() for c in _list("country")}
    asns = {_asn(a) for a in _list("asn")}
    org = request.args.get("org", "").strip().lower()
    kinds = _list("kind")
    _known("kind", kinds, load_networks()["kinds"].keys() | {"hosting"})
    clusters = _list("cluster")
    _known("cluster", clusters, load_clusters())
    c2, multi, has_domain, new = _bool("c2"), _bool("multi"), _bool("has_domain"), _bool("new")
    c2_names = {n.lower() for n in _list("c2_name")}
    try:
        ports = {int(p) for p in _list("port")}
    except ValueError:
        raise ApiError(400, "bad_parameter", "port: expected integers") from None
    nets = []
    for c in _list("cidr"):
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            raise ApiError(400, "bad_parameter", f"cidr: {c!r} is not a network") from None
    source = request.args.get("source") or ""
    if source:
        _choice("source", ("ctiscan", "ctiurl", "external"), "")
    q = request.args.get("q", "").strip().lower()
    fs_from, fs_to, ls_from, ls_to = _day("first_seen_from"), _day("first_seen_to"), _day("last_seen_from"), _day("last_seen_to")
    active_since = s["active_since"]
    num = _idx()["num"] if nets else {}

    def keep(h: dict[str, Any]) -> bool:
        if scope == "active" and h["last_seen"] < active_since:
            return False
        if agents and not any(a in h["tools"] for a in agents):
            return False
        if level and level not in ([h["tools"][a] for a in agents if a in h["tools"]] if agents else h["tools"].values()):
            return False
        if countries and h["country"] not in countries:
            return False
        if asns and (h["asn"] or "").upper() not in asns:
            return False
        if org and org not in (h["org"] or "").lower():
            return False
        if kinds and (h.get("kind") or "hosting") not in kinds:
            return False
        if clusters and not any(c in h["clusters"] for c in clusters):
            return False
        if c2 is not None and bool(h["c2"]) != c2:
            return False
        if c2_names and not any(c.lower() in c2_names for c in h["c2"]):
            return False
        if multi is not None and (len(h["tools"]) >= 2) != multi:
            return False
        if has_domain is not None and bool(h["domains"]) != has_domain:
            return False
        if ports and not any(p in ports for l in h["ports"].values() for p in l):
            return False
        if nets and not any(num[h["ip"]] in n for n in nets if n.version == num[h["ip"]].version):
            return False
        if source and source not in h["sources"]:
            return False
        if new is not None and (h["first_seen"] >= active_since) != new:
            return False
        if fs_from and h["first_seen"] < fs_from or fs_to and h["first_seen"] > fs_to:
            return False
        if ls_from and h["last_seen"] < ls_from or ls_to and h["last_seen"] > ls_to:
            return False
        if q and q not in h["ip"] and q not in (h["org"] or "").lower() and q not in (h["asn"] or "").lower() \
                and not any(q in d["name"] for d in h["domains"]):
            return False
        return True
    return keep


def _sorted(hosts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    key = _choice("sort", ("last_seen", "first_seen", "ip", "country", "asn"), "last_seen")
    desc = _choice("order", ("desc", "asc"), "asc" if key in ("ip", "country", "asn") and "order" not in request.args else "desc") == "desc"
    num = _idx()["num"]
    if key == "ip":
        return sorted(hosts, key=lambda h: (num[h["ip"]].version, int(num[h["ip"]])), reverse=desc)
    if key == "asn":
        return sorted(hosts, key=lambda h: int(re.sub(r"\D", "", h["asn"] or "") or 0), reverse=desc)
    if key == "last_seen" and desc:
        return hosts  # the cached list is already in that order
    return sorted(hosts, key=lambda h: h[key] or "", reverse=desc)


def select() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    s = _summary()
    keep = host_filter(s)
    return s, _sorted([h for h in _all_hosts() if keep(h)])


# ── serialisation ────────────────────────────────────────────────────────
def host_out(h: dict[str, Any], s: dict[str, Any]) -> dict[str, Any]:
    names = tools()
    out = {
        "ip": h["ip"],
        "active": h["last_seen"] >= s["active_since"] and not h.get("false_positive"),
        "first_seen": h["first_seen"],
        "last_seen": h["last_seen"],
        "agents": [{"slug": a, "name": names[a]["name"] if a in names else a, "level": lvl,
                    "ports": h["ports"].get(a, []), "families": h["families"].get(a, [])} for a, lvl in h["tools"].items()],
        "network": {"asn": h["asn"] or None, "org": h["org"] or None, "country": h["country"] or None,
                    "kind": h.get("kind") or "hosting", "rdns": h.get("rdns", [])},
        "domains": [{"name": d["name"], "agents": d["tools"]} for d in h["domains"]],
        "cohosting": {"c2": h["c2"], "classes": h["classes"]},
        "clusters": h["clusters"],
        "sources": h["sources"],
        "warninglists": h.get("warninglists", []),
        "links": {"self": f"/api/v1/hosts/{h['ip']}", "html": f"/host/{h['ip']}"},
    }
    if h.get("false_positive"):  # only on the host's own record: lists never hold a false positive
        out["false_positive"] = h["false_positive"]
    return out


def _pruned(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    fields = _list("fields")
    if not fields:
        return rows
    if rows:
        _known("fields", fields, rows[0].keys())
    return [{k: r[k] for k in fields} for r in rows]


def _meta(s: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"ref_day": s["ref_day"], "active_since": s["active_since"], **extra, "attribution": ATTRIBUTION}


def envelope(s: dict[str, Any], data: Any, **extra: Any) -> Response:
    return jsonify({"meta": _meta(s, **extra), "data": data})


def paged(s: dict[str, Any], rows: list[Any], out: Callable[[Any], Any] | None = None) -> Response:
    limit, offset = _int("limit", DEFAULT_LIMIT, 1, MAX_LIMIT), _int("offset", 0, 0, 10 ** 9)
    page = rows[offset: offset + limit]
    data = _pruned([out(r) for r in page] if out else page)
    nxt = None
    if offset + limit < len(rows):
        args = {**request.args.to_dict(), "limit": limit, "offset": offset + limit}
        nxt = request.path + "?" + urlencode(args)
    return envelope(s, data, total=len(rows), count=len(data), limit=limit, offset=offset, next=nxt)


# ── request plumbing ─────────────────────────────────────────────────────
@bp.before_request
def _gate() -> Response | None:
    fn = bp_view()
    if fn is not None:
        unknown = sorted(set(request.args) - fn._params)
        if unknown:
            known = ", ".join(sorted(fn._params)) or "none"
            raise ApiError(400, "unknown_parameter", f"Unknown parameter {', '.join(unknown)}. Accepted here: {known}.")
    if request.method == "GET":
        tag = _etag()
        if tag and tag in request.headers.get("If-None-Match", ""):
            return Response(status=304, headers={"ETag": tag})
    return None


def bp_view() -> Any:
    from flask import current_app
    fn = current_app.view_functions.get(request.endpoint or "")
    return fn if fn is not None and hasattr(fn, "_params") else None


def _etag() -> str:
    """The data changes once a day: an answer is identified by the collection and the URL."""
    try:
        stamp = _deps["stamp"]()
    except Exception:
        return ""
    if not stamp:
        return ""
    return '"' + hashlib.sha1(f"{API_VERSION}|{stamp}|{request.full_path}".encode()).hexdigest()[:20] + '"'


@bp.after_request
def _headers(resp: Response) -> Response:
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    resp.headers["X-API-Version"] = API_VERSION
    if request.method == "GET" and resp.status_code == 200:
        tag = _etag()
        if tag:
            resp.headers["ETag"] = tag
    return resp


def error_response(status: int, code: str, message: str) -> Response:
    resp = jsonify({"error": {"status": status, "code": code, "message": message, "documentation": "/api"}})
    resp.status_code = status
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


@bp.errorhandler(ApiError)
def _api_error(e: ApiError) -> Response:
    return error_response(e.status, e.code, e.message)


# ── meta ─────────────────────────────────────────────────────────────────
@route("/", "Entry point: version, data day and the list of endpoints.", "Meta")
def api_index() -> Response:
    s = _deps["summary"]() or {}
    return jsonify({
        "name": "offensive.agency API", "version": API_VERSION, "documentation": "/api", "openapi": "/api/v1/openapi.json",
        "ref_day": s.get("ref_day"), "attribution": ATTRIBUTION,
        "notes": ["Read-only, no key, no registration.", "The data is refreshed once a day: send If-None-Match with the ETag you received.",
                  "A listed IP runs an exposed agent console. It says nothing about who runs it or why."],
        "endpoints": [{"methods": e["methods"], "path": "/api/v1" + e["path"], "summary": e["summary"]} for e in ENDPOINTS],
    })


@route("/status", "Health and freshness of the data.", "Meta")
def api_status() -> Response:
    s = _summary()
    meta = store.meta()
    return envelope(s, {"store": "up", "last_collection": meta.get("last_ingest"), "ref_day": s["ref_day"],
                        "first_day": s["days"][0], "days_of_history": len(s["days"]), "active_window_days": stats_mod.ACTIVE_DAYS,
                        "hosts_active": s["active"], "hosts_total": s["total"], "domains_active": s["domains"],
                        "agents": len(s["tools"]), "decoys_dropped": int(meta.get("decoys_dropped") or 0)})


@route("/openapi.json", "OpenAPI 3.1 description of this API.", "Meta")
def api_openapi() -> Response:
    return jsonify(openapi())


# ── hosts ────────────────────────────────────────────────────────────────
@route("/hosts", "Hosts running an exposed agent, filtered, sorted and paginated.", "Hosts",
       HOST_FILTERS + SORTING + PAGING + ("fields",), example="/api/v1/hosts?agent=artex&country=DE&level=confirmed&limit=50")
def api_hosts() -> Response:
    s, rows = select()
    return paged(s, rows, lambda h: host_out(h, s))


@route("/hosts/<ip>", "One host: agents, network, domains, every co-hosted service and the days it was seen.", "Hosts",
       example="/api/v1/hosts/49.51.141.166",
       description="A host confirmed as a false positive keeps its record, with `false_positive` (`confirmed`, `reason`) and "
                   "`active` false; it is left out of every list, feed and counter.")
def api_host(ip: str) -> Response:
    s = _summary()
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        raise ApiError(400, "bad_parameter", f"{ip!r} is not an IP address") from None
    h = _idx()["by_ip"].get(ip) or store.get_host(ip)
    if not h:
        raise ApiError(404, "not_found", f"{ip} is not in the tracker.")
    out = host_out(h, s)
    out["titles"] = h["titles"]
    out["services"] = [{**sv, "agents": sv.get("tools", [])} for sv in store.get_services(ip)]
    for sv in out["services"]:
        sv.pop("tools", None)
    out["timeline"] = store.host_days(ip, list(h["tools"]), s["days"])
    by_name = {d["name"]: d for d in _domains()}
    for d in h["domains"]:  # a false positive host keeps its names, which the domain lists leave out
        if d["name"] not in by_name and (row := store.get_domain(d["name"])):
            by_name[d["name"]] = row
    out["domains"] = [{"name": d["name"], "agents": d["tools"], **{k: by_name[d["name"]].get(k) for k in ("first_seen", "last_seen") if d["name"] in by_name},
                       "behind_cdn": bool(by_name.get(d["name"], {}).get("behind_cdn")),
                       "warninglists": by_name.get(d["name"], {}).get("warninglists", []),
                       **({"false_positive": by_name[d["name"]]["false_positive"]} if by_name.get(d["name"], {}).get("false_positive") else {})}
                      for d in h["domains"]]
    return envelope(s, out)


FACETS: dict[str, Callable[[dict[str, Any]], list[Any]]] = {
    "agent": lambda h: list(h["tools"]),
    "level": lambda h: sorted(set(h["tools"].values())),
    "country": lambda h: [h["country"] or "??"],
    "asn": lambda h: [h["asn"] or "unknown"],
    "org": lambda h: [h["org"] or "unknown"],
    "kind": lambda h: [h.get("kind") or "hosting"],
    "port": lambda h: sorted({p for l in h["ports"].values() for p in l}),
    "c2": lambda h: h["c2"],
    "cluster": lambda h: h["clusters"],
    "first_seen": lambda h: [h["first_seen"]],
    "last_seen": lambda h: [h["last_seen"]],
}


@route("/facets", "Counts of hosts per value of one or several fields, with the same filters as /hosts.", "Hosts",
       HOST_FILTERS + ("by", "top"), example="/api/v1/facets?by=country,asn&agent=cyberstrikeai&top=10")
def api_facets() -> Response:
    s = _summary()
    by = _list("by") or ["agent", "country", "asn", "kind"]
    _known("by", by, FACETS)
    top = _int("top", 20, 1, 1000)
    keep = host_filter(s)
    rows = [h for h in _all_hosts() if keep(h)]
    data = {f: [{"value": v, "count": n} for v, n in Counter(x for h in rows for x in FACETS[f](h)).most_common(top)] for f in by}
    return envelope(s, data, hosts=len(rows))


# ── bulk lookup ──────────────────────────────────────────────────────────
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def _indicators() -> list[str]:
    if request.method == "GET":
        items = _list("indicators")
        if len(items) > 100:
            raise ApiError(400, "too_many", "GET accepts 100 indicators at most. Use POST for more.")
        return items
    if request.is_json:
        body = request.get_json(silent=True)
        found: Any = body.get("indicators") if isinstance(body, dict) else body
        if not isinstance(found, list) or not all(isinstance(x, str) for x in found):
            raise ApiError(400, "bad_body", 'Expected {"indicators": ["1.2.3.4", "example.com", "10.0.0.0/8"]}.')
        return [x.strip() for x in found if x.strip()]
    text = request.get_data(as_text=True)
    return [x.strip() for x in re.split(r"[\s,;]+", text) if x.strip()]


@route("/lookup", "Bulk lookup: send your IPs, networks and domains, get back the ones the tracker knows.", "Lookup",
       ("indicators",), methods=("GET", "POST"), example="/api/v1/lookup?indicators=49.51.141.166,artex.h1xx.net,5.39.0.0/16",
       description=f"POST a JSON body {{\"indicators\": [...]}} or plain text with one indicator per line, {MAX_INDICATORS} at most "
                   f"({MAX_CIDRS} networks). The whole history is searched; each match says whether the host is still active. "
                   "A domain also matches its subdomains. IPs and names confirmed as false positives come back in `false_positives` "
                   "(with the day of the confirmation and the reason), never in `matches`.")
def api_lookup() -> Response:
    s = _summary()
    items = list(dict.fromkeys(_indicators()))
    if not items:
        raise ApiError(400, "bad_body", "No indicator given.")
    if len(items) > MAX_INDICATORS:
        raise ApiError(413, "too_many", f"{len(items)} indicators sent, {MAX_INDICATORS} at most per call.")
    idx = _idx()
    doms = {d["name"]: d for d in _domains()}
    fps, fpd = store.fp_ips(), store.fp_domains()
    matches, false_pos, not_found, invalid = [], [], [], []
    cidrs = 0

    def fp_ip(ip: str) -> dict[str, Any]:
        return {"ip": ip, **fps[ip], "links": {"self": f"/api/v1/hosts/{ip}", "html": f"/host/{ip}"}}

    def fp_domain(name: str) -> dict[str, Any]:
        return {"domain": name, **fpd[name], "links": {"self": f"/api/v1/domains/{name}"}}

    def brief(h: dict[str, Any]) -> dict[str, Any]:
        o = host_out(h, s)
        return {k: o[k] for k in ("ip", "active", "first_seen", "last_seen", "agents", "network", "cohosting", "clusters", "warninglists", "links")}

    for raw in items:
        item = raw.lower().rstrip(".")
        try:
            ip = str(ipaddress.ip_address(item))
        except ValueError:
            ip = ""
        if ip:
            h = idx["by_ip"].get(ip)
            if h:
                matches.append({"indicator": raw, "type": "ip", "hosts": [brief(h)]})
            elif ip in fps:
                false_pos.append({"indicator": raw, "type": "ip", "entries": [fp_ip(ip)]})
            else:
                not_found.append(raw)
            continue
        if "/" in item:
            try:
                net = ipaddress.ip_network(item, strict=False)
            except ValueError:
                invalid.append(raw)
                continue
            cidrs += 1
            if cidrs > MAX_CIDRS:
                raise ApiError(413, "too_many", f"{MAX_CIDRS} networks at most per call.")
            hit = [h for h in idx["src"] if idx["num"][h["ip"]].version == net.version and idx["num"][h["ip"]] in net]
            fhit = [a for a in fps if (n := ipaddress.ip_address(a)).version == net.version and n in net]
            if hit:
                matches.append({"indicator": raw, "type": "cidr", "hosts": [brief(h) for h in hit]})
            if fhit:
                false_pos.append({"indicator": raw, "type": "cidr", "entries": [fp_ip(a) for a in sorted(fhit, key=ipaddress.ip_address)]})
            if not hit and not fhit:
                not_found.append(raw)
            continue
        if _DOMAIN.match(item):
            names = [n for n in doms if n == item or n.endswith("." + item)]
            fnames = sorted(n for n in fpd if n == item or n.endswith("." + item))
            if fnames:
                false_pos.append({"indicator": raw, "type": "domain", "entries": [fp_domain(n) for n in fnames]})
            if names:
                ips = sorted({ip for n in names for ip in doms[n]["ips"]})
                matches.append({"indicator": raw, "type": "domain",
                                "domains": [{"name": n, "agents": doms[n]["tools"], "ips": doms[n]["ips"], "first_seen": doms[n]["first_seen"],
                                             "last_seen": doms[n]["last_seen"], "behind_cdn": bool(doms[n].get("behind_cdn")),
                                             "warninglists": doms[n].get("warninglists", [])} for n in sorted(names)],
                                "hosts": [brief(idx["by_ip"][i]) for i in ips if i in idx["by_ip"]]})
            elif not fnames:
                not_found.append(raw)
            continue
        invalid.append(raw)
    return envelope(s, {"matches": matches, "false_positives": false_pos, "not_found": not_found, "invalid": invalid},
                    submitted=len(items), matched=len(matches), false_positives=len(false_pos), not_found=len(not_found), invalid=len(invalid))


# ── domains ──────────────────────────────────────────────────────────────
def _domain_out(d: dict[str, Any], s: dict[str, Any]) -> dict[str, Any]:
    return {"name": d["name"], "active": d["last_seen"] >= s["active_since"], "first_seen": d["first_seen"], "last_seen": d["last_seen"],
            "agents": d["tools"], "ips": d["ips"], "behind_cdn": bool(d.get("behind_cdn")), "warninglists": d.get("warninglists", []),
            "links": {"self": f"/api/v1/domains/{d['name']}"}}


@route("/domains", "Domain names that serve an agent (seen by ONYPHE ctiurl, a few by the external source).", "Domains",
       ("scope", "agent", "level", "q", "first_seen_from", "last_seen_from") + PAGING + ("fields",), example="/api/v1/domains?agent=artex")
def api_domains() -> Response:
    s = _summary()
    scope = _choice("scope", ("active", "all"), "active")
    agents = _list("agent")
    _known("agent", agents, tools())
    level = request.args.get("level") or ""
    if level:
        _choice("level", ("confirmed", "probable"), "")
    q, fs, ls = request.args.get("q", "").strip().lower(), _day("first_seen_from"), _day("last_seen_from")
    rows = []
    for d in _domains():
        if scope == "active" and d["last_seen"] < s["active_since"]:
            continue
        if agents and not any(a in d["tools"] for a in agents):
            continue
        if level and level not in d["tools"].values():
            continue
        if q and q not in d["name"] or fs and d["first_seen"] < fs or ls and d["last_seen"] < ls:
            continue
        rows.append(d)
    return paged(s, rows, lambda d: _domain_out(d, s))


@route("/domains/<name>", "One domain name and the hosts behind it.", "Domains", example="/api/v1/domains/artex.h1xx.net",
       description="A name confirmed as a false positive keeps its record, with `false_positive` (`confirmed`, `reason`) and `active` false.")
def api_domain(name: str) -> Response:
    s = _summary()
    name = name.lower().rstrip(".")
    d = next((x for x in _domains() if x["name"] == name), None)
    if not d and name in store.fp_domains():
        d = store.get_domain(name)
    if not d:
        raise ApiError(404, "not_found", f"{name} is not in the tracker.")
    by_ip = _idx()["by_ip"]
    hosts = []
    for i in d["ips"]:  # the IPs of a false positive name may be false positives too: show them on its own record
        h = by_ip.get(i) or (store.get_host(i) if i in store.fp_ips() else None)
        if h:
            hosts.append(host_out(h, s))
    out = {**_domain_out(d, s), "hosts": hosts}
    if d.get("false_positive"):
        out["active"] = False
        out["false_positive"] = d["false_positive"]
    return envelope(s, out)


# ── agents, clusters, C2 ─────────────────────────────────────────────────
def _agent_out(slug: str, s: dict[str, Any], full: bool = False) -> dict[str, Any]:
    tracked = slug in tools()
    t, st = (tools() if tracked else catalog())[slug], s["tools"].get(slug, {})
    out = {"slug": slug, "name": t["name"], "tracked": tracked, "category": category(slug), "summary": t.get("summary"), "repository": t.get("repo"),
           "default_port": t.get("default_port"),
           "hosts_active": st.get("active", 0), "hosts_confirmed": st.get("confirmed", 0), "hosts_new": st.get("new", 0),
           "hosts_total": st.get("total", 0),
           "links": {"self": f"/api/v1/agents/{slug}", "hosts": f"/api/v1/hosts?agent={slug}" if tracked else None, "html": f"/agent/{slug}"}}
    if full:
        out["profile"] = profile(slug)
        out["clusters"] = [c for c, v in load_clusters().items() if v.get("tool") == slug]
    if full and tracked:
        out["top"] = {k: [{"value": v, "count": n} for v, n in st.get(k, [])] for k in ("countries", "orgs", "ports")}
        out["series"] = {"days": s["days"], "hosts": s["series"].get(slug, [])}
        device = load_sigs()["device_tag"]
        out["detection"] = {
            "rule": "Two independent families on one IP make it confirmed, one makes it probable.",
            "strong_families": t.get("strong", []), "weak_families": t.get("weak", []),
            "fingerprints": ([{"family": "onyphe", "query": f"{device} component.product:{t['onyphe_product']}"}] if t.get("onyphe_product") else [])
                            + [{"family": i["family"], "name": i["name"], "query": i["query"]} for i in t["indicators"]],
        }
    return out


@route("/agents", "The agents: those tracked online with their counters, then those reviewed but not seen online.", "Agents", ("tracked", "category"),
       example="/api/v1/agents?tracked=1")
def api_agents() -> Response:
    s = _summary()
    want = _bool("tracked")
    cat = _choice("category", tuple(CATEGORIES), "") if request.args.get("category") else None
    rows = sorted((_agent_out(a, s) for a in tools()), key=lambda a: -a["hosts_active"]) if want is not False else []
    if want is not True:
        rows += [_agent_out(a, s) for a in catalog()]
    if cat:
        rows = [r for r in rows if r["category"] == cat]
    return envelope(s, rows, total=len(rows))


@route("/agents/<slug>", "One agent: description, traces to look for in your own logs and, when tracked, counters, daily series, top lists and the ONYPHE fingerprints.", "Agents",
       example="/api/v1/agents/artex")
def api_agent(slug: str) -> Response:
    s = _summary()
    if slug not in tools() and slug not in catalog():
        raise ApiError(404, "not_found", f"Unknown agent {slug!r}. See /api/v1/agents.")
    return envelope(s, _agent_out(slug, s, full=True))


def _cluster_out(slug: str, s: dict[str, Any]) -> dict[str, Any]:
    c = load_clusters()[slug]
    return {"slug": slug, "name": c["name"], "summary": c.get("summary"), "agent": c.get("tool"), "repository": c.get("repo"),
            "first_seen": str(c.get("first_seen") or "") or None, "hosts": s.get("clusters", {}).get(slug, 0), "rules": c.get("match", []),
            "note": "A cluster groups hosts that share a deployment detail. It is not an attribution.",
            "links": {"self": f"/api/v1/clusters/{slug}", "hosts": f"/api/v1/hosts?cluster={slug}&scope=all", "html": f"/cluster/{slug}"}}


@route("/clusters", "Clusters: hosts that share a deployment detail.", "Clusters")
def api_clusters() -> Response:
    s = _summary()
    return envelope(s, [_cluster_out(c, s) for c in load_clusters()], total=len(load_clusters()))


@route("/clusters/<slug>", "One cluster and its hosts (whole history).", "Clusters", PAGING + ("fields",), example="/api/v1/clusters/antifox")
def api_cluster(slug: str) -> Response:
    s = _summary()
    if slug not in load_clusters():
        raise ApiError(404, "not_found", f"Unknown cluster {slug!r}. See /api/v1/clusters.")
    rows = [h for h in _all_hosts() if slug in h["clusters"]]
    resp = paged(s, rows, lambda h: host_out(h, s))
    body = resp.get_json()
    body["cluster"] = _cluster_out(slug, s)
    return jsonify(body)


@route("/c2", "Command and control frameworks seen on the same IP as an agent.", "Co-hosting", ("scope",))
def api_c2() -> Response:
    s = _summary()
    scope = _choice("scope", ("active", "all"), "active")
    hosts = [h for h in _all_hosts() if h["c2"] and (scope == "all" or h["last_seen"] >= s["active_since"])]
    names = Counter(c for h in hosts for c in h["c2"])
    data = [{"name": n, "hosts": k, "agents": dict(Counter(a for h in hosts if n in h["c2"] for a in h["tools"]).most_common()),
             "links": {"hosts": f"/api/v1/hosts?c2_name={quote(n)}&scope={scope}"}} for n, k in names.most_common()]
    return envelope(s, data, total=len(data), hosts=len(hosts))


# ── statistics and history ───────────────────────────────────────────────
@route("/stats", "Global counters and top lists of the active window.", "Statistics")
def api_stats() -> Response:
    s = _summary()
    pair = lambda rows: [{"value": v, "count": n} for v, n in rows]  # noqa: E731
    return envelope(s, {
        "hosts_active": s["active"], "hosts_total": s["total"], "hosts_new": s["new"], "hosts_multi_agent": s["multi"],
        "hosts_with_c2": s["with_c2"], "domains_active": s["domains"], "domains_behind_cdn": s["domains_cdn"],
        "network_kinds": s["kinds"], "clusters": s["clusters"],
        "agents": {a: {k: t[k] for k in ("name", "active", "confirmed", "new", "total")} for a, t in s["tools"].items()},
        "top": {"countries": pair(s["countries"]), "orgs": pair(s["orgs"]), "c2": pair(s["c2"]), "agent_pairs": pair(s["pairs"])},
    })


@route("/timeline", "Hosts seen per day and per agent, since the first collection.", "Statistics", ("agent",),
       example="/api/v1/timeline?agent=artex,pentagi")
def api_timeline() -> Response:
    s = _summary()
    agents = _list("agent") or list(s["series"])
    _known("agent", agents, s["series"])
    series = {a: s["series"][a] for a in agents}
    return envelope(s, {"days": s["days"], "agents": series, "total": [sum(col) for col in zip(*series.values())],
                        "active_7d": {"days": s.get("days7", []), "all_sources": s.get("active7", []), "onyphe": s.get("active7_onyphe", [])}},
                    note="An IP running two agents counts once per agent in the total. A single day only shows the IPs scanned that day: "
                         "active_7d gives the distinct IPs over the seven days ending on each day, for every agent together.")


@route("/days/<day>", "The IPs seen on one day, per agent.", "Statistics", ("agent",), example="/api/v1/days/2026-11-20")
def api_day(day: str) -> Response:
    s = _summary()
    try:
        day = date.fromisoformat(day).isoformat()
    except ValueError:
        raise ApiError(400, "bad_parameter", "Expected a day as YYYY-MM-DD.") from None
    if day not in s["days"]:
        raise ApiError(404, "not_found", f"No collection covers {day}. Known days: {s['days'][0]} to {s['days'][-1]}.")
    agents = _list("agent") or list(tools())
    _known("agent", agents, tools())
    seen = store.day_members(day, agents)
    return envelope(s, {"day": day, "agents": {a: sorted(ips) for a, ips in seen.items() if ips}},
                    total=len(set().union(*seen.values())) if seen else 0)


WINDOW_DAYS = stats_mod.ACTIVE_DAYS
MAP_FILTERS = ("agent", "level", "kind", "cluster", "c2", "c2_name", "multi", "has_domain", "asn", "org", "port", "source", "q", "from", "to")
_seen_cache: dict[str, Any] = {"stamp": None, "days": {}}


def _seen(s: dict[str, Any]) -> dict[str, dict[str, tuple[str, ...]]]:
    """IPs per day and per agent, read once per collection."""
    stamp = (_deps["stamp"](), len(s["days"]))
    if _seen_cache["stamp"] != stamp:
        _seen_cache.update(stamp=stamp, days=store.days_members(s["days"], list(tools())))
    return _seen_cache["days"]


@route("/map", "Hosting countries day by day: distinct IPs per country for every day of the history, and over a period.", "Statistics",
       MAP_FILTERS, example="/api/v1/map?agent=artex&from=2026-11-01&to=2026-11-22",
       description="A host counts on a day when one of the selected agents was seen on it that day. The other filters apply to the host as "
                   "the tracker knows it today. `days[i]` matches index i of every list. `period` counts each IP once over from..to. "
                   "`window` holds the same lists counted over the seven days ending on each day (fewer for the first six days; "
                   "`in_progress` tells that the last day is not over, so its window is short of a full day): "
                   "an IP is scanned about once a week, so this is the figure to compare with the active hosts.")
def api_map() -> Response:
    s = _summary()
    days: list[str] = s["days"]
    agents = _list("agent") or list(tools())
    keep = host_filter(s, "all")
    start, end = _day("from") or days[0], _day("to") or days[-1]
    if start > end:
        raise ApiError(400, "bad_parameter", "from must not be after to")
    country = {h["ip"]: h["country"] or "??" for h in _all_hosts() if keep(h)}
    seen = _seen(s)
    n = len(days)
    per_country: dict[str, list[int]] = {}
    per_agent: dict[str, dict[str, list[int]]] = {}
    total = [0] * n
    span: dict[str, set[str]] = {}
    span_agent: dict[str, dict[str, set[str]]] = {}
    day_all: list[set[str]] = []
    day_agent: list[dict[str, set[str]]] = []
    for i, d in enumerate(days):
        inside = start <= d <= end
        today: set[str] = set()
        mine: dict[str, set[str]] = {}
        day_all.append(today)
        day_agent.append(mine)
        for a in agents:
            for ip in seen.get(d, {}).get(a, ()):
                cc = country.get(ip)
                if cc is None:
                    continue
                mine.setdefault(a, set()).add(ip)
                per_agent.setdefault(cc, {}).setdefault(a, [0] * n)[i] += 1
                if inside:
                    span_agent.setdefault(cc, {}).setdefault(a, set()).add(ip)
                if ip not in today:
                    today.add(ip)
                    per_country.setdefault(cc, [0] * n)[i] += 1
                    if inside:
                        span.setdefault(cc, set()).add(ip)
        total[i] = len(today)
    # Same lists over the seven days ending on each day: one day alone only shows what was scanned that day.
    win_total = [0] * n
    win_country: dict[str, list[int]] = {}
    win_agent: dict[str, dict[str, list[int]]] = {}
    for i in range(n):
        lo = max(0, i - WINDOW_DAYS + 1)
        ips = set().union(*day_all[lo:i + 1])
        win_total[i] = len(ips)
        for ip in ips:
            win_country.setdefault(country[ip], [0] * n)[i] += 1
        for a in agents:
            for ip in set().union(*(day_agent[j].get(a, ()) for j in range(lo, i + 1))):
                win_agent.setdefault(country[ip], {}).setdefault(a, [0] * n)[i] += 1
    order = sorted(per_country, key=lambda c: -max(per_country[c]))
    win_order = sorted(win_country, key=lambda c: -max(win_country[c]))
    return envelope(s, {
        "days": days,
        "total": total,
        "countries": {c: per_country[c] for c in order},
        "agents": {c: per_agent[c] for c in order},
        "window": {"days": WINDOW_DAYS, "in_progress": days[-1] == datetime.now(timezone.utc).date().isoformat(), "total": win_total, "countries": {c: win_country[c] for c in win_order},
                   "agents": {c: win_agent.get(c, {}) for c in win_order}},
        "period": {"from": start, "to": end, "total": sum(len(v) for v in span.values()),
                   "countries": dict(sorted(((c, len(v)) for c, v in span.items()), key=lambda x: -x[1])),
                   "agents": {c: {a: len(v) for a, v in span_agent[c].items()} for c in span}},
    }, note="An IP running two agents counts once per country and once under each agent.")


@route("/changes", "What changed since a day: hosts that appeared, and hosts that left the active window.", "Statistics",
       ("since", "agent", "country", "asn", "kind"), example="/api/v1/changes?since=2026-11-20",
       description="`new` lists hosts first seen on or after `since`. `gone` lists hosts that were active the day before `since` "
                   "and are no longer active. Poll it daily with yesterday's date to keep a local copy in sync.")
def api_changes() -> Response:
    s = _summary()
    since = _day("since")
    if not since:
        raise ApiError(400, "missing_parameter", "since is required (YYYY-MM-DD).")
    if since > s["ref_day"]:
        raise ApiError(400, "bad_parameter", f"since is after the last day of data ({s['ref_day']}).")
    agents = _list("agent")
    _known("agent", agents, tools())
    countries, asns, kinds = {c.upper() for c in _list("country")}, {_asn(a) for a in _list("asn")}, _list("kind")
    was_active_from = stats_mod.active_since((date.fromisoformat(since) - timedelta(days=1)).isoformat())
    new, gone = [], []
    for h in _all_hosts():
        if agents and not any(a in h["tools"] for a in agents) or countries and h["country"] not in countries \
                or asns and (h["asn"] or "").upper() not in asns or kinds and (h.get("kind") or "hosting") not in kinds:
            continue
        row = {"ip": h["ip"], "agents": h["tools"], "country": h["country"] or None, "asn": h["asn"] or None,
               "kind": h.get("kind") or "hosting", "first_seen": h["first_seen"], "last_seen": h["last_seen"]}
        if h["first_seen"] >= since:
            new.append(row)
        elif was_active_from <= h["last_seen"] < s["active_since"]:
            gone.append(row)
    return envelope(s, {"new": new, "gone": gone}, since=since, new=len(new), gone=len(gone))


# ── feeds ────────────────────────────────────────────────────────────────
FEED_PARAMS = HOST_FILTERS + ("include_cdn",)


def _feed_hosts(drop_cdn: bool = True) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    s = _summary()
    keep = host_filter(s)
    cdn = drop_cdn and not _bool("include_cdn")
    return s, [h for h in _all_hosts() if keep(h) and not (cdn and h.get("kind") == "cdn")]


def _text(body: str, mimetype: str = "text/plain") -> Response:
    return Response(body, mimetype=mimetype)


@route("/feeds/ips.txt", "Plain list of IPs, one per line. CDN fronts left out.", "Feeds", FEED_PARAMS,
       example="/api/v1/feeds/ips.txt?level=confirmed")
def feed_ips() -> Response:
    _, rows = _feed_hosts()
    return _text("".join(h["ip"] + "\n" for h in rows))


@route("/feeds/domains.txt", "Plain list of domain names serving an agent, one per line.", "Feeds", ("scope", "agent"),
       example="/api/v1/feeds/domains.txt?agent=artex")
def feed_domains() -> Response:
    s = _summary()
    scope = _choice("scope", ("active", "all"), "active")
    agents = _list("agent")
    _known("agent", agents, tools())
    return _text("".join(d["name"] + "\n" for d in _domains()
                         if (scope == "all" or d["last_seen"] >= s["active_since"]) and (not agents or any(a in d["tools"] for a in agents))))


CSV_COLUMNS = ("ip", "active", "agents", "levels", "ports", "network_kind", "asn", "org", "country", "domains", "first_seen", "last_seen", "c2", "clusters")


@route("/feeds/hosts.csv", "Every host as CSV, one line per IP. Multiple values are separated by |.", "Feeds", HOST_FILTERS)
def feed_csv() -> Response:
    s, rows = _feed_hosts(drop_cdn=False)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for h in rows:
        w.writerow([h["ip"], int(h["last_seen"] >= s["active_since"]), "|".join(h["tools"]), "|".join(h["tools"].values()),
                    "|".join(str(p) for p in sorted({p for l in h["ports"].values() for p in l})), h.get("kind") or "hosting",
                    h["asn"], h["org"], h["country"], "|".join(d["name"] for d in h["domains"]), h["first_seen"], h["last_seen"],
                    "|".join(h["c2"]), "|".join(h["clusters"])])
    return _text(buf.getvalue(), "text/csv")


@route("/feeds/hosts.ndjson", "Every host as newline-delimited JSON, same records as /hosts.", "Feeds", HOST_FILTERS)
def feed_ndjson() -> Response:
    s, rows = _feed_hosts(drop_cdn=False)
    return _text("".join(json.dumps(host_out(h, s), ensure_ascii=False, separators=(",", ":")) + "\n" for h in rows), "application/x-ndjson")


def _uid(kind: str, value: str) -> str:
    return str(uuid.uuid5(NS, f"{kind}|{value}"))


def _ts(day: str) -> str:
    return f"{day}T00:00:00.000Z"


@route("/feeds/stix.json", "STIX 2.1 bundle: one indicator per IP, linked to the agent it runs. CDN fronts left out.", "Feeds", FEED_PARAMS,
       description="Identifiers are deterministic: the same IP keeps the same indicator id from one day to the next.")
def feed_stix() -> Response:
    s, rows = _feed_hosts()
    ident = f"identity--{_uid('identity', 'offensive.agency')}"
    objs: list[dict[str, Any]] = [{"type": "identity", "spec_version": "2.1", "id": ident, "created": _ts(s["days"][0]), "modified": _ts(s["days"][0]),
                                   "name": "offensive.agency", "identity_class": "organization", "description": ATTRIBUTION}]
    used = sorted({a for h in rows for a in h["tools"]})
    tool_id = {a: f"tool--{_uid('tool', a)}" for a in used}
    for a in used:
        t = tools()[a]
        objs.append({"type": "tool", "spec_version": "2.1", "id": tool_id[a], "created": _ts(s["days"][0]), "modified": _ts(s["days"][0]),
                     "created_by_ref": ident, "name": t["name"], "description": t.get("summary") or "", "tool_types": ["exploitation"],
                     "external_references": [{"source_name": "offensive.agency", "url": f"{SITE}/agent/{a}"}]})
    for h in rows:
        v6 = ":" in h["ip"]
        iid = f"indicator--{_uid('indicator', h['ip'])}"
        names = ", ".join(tools()[a]["name"] for a in h["tools"])
        objs.append({
            "type": "indicator", "spec_version": "2.1", "id": iid, "created": _ts(h["first_seen"]), "modified": _ts(h["last_seen"]),
            "created_by_ref": ident, "name": f"Exposed offensive AI agent: {names}",
            "description": "Agent console exposed on the Internet, seen by ONYPHE. An exposed instance says nothing about who runs it or why.",
            "indicator_types": ["anomalous-activity"], "pattern_type": "stix",
            "pattern": f"[{'ipv6' if v6 else 'ipv4'}-addr:value = '{h['ip']}']",
            "valid_from": _ts(h["first_seen"]), "confidence": 85 if "confirmed" in h["tools"].values() else 50,
            "labels": [f"agent:{a}" for a in h["tools"]] + [f"network:{h.get('kind') or 'hosting'}"] + (["co-hosted-c2"] if h["c2"] else []),
            "external_references": [{"source_name": "offensive.agency", "url": f"{SITE}/host/{h['ip']}"}],
        })
        for a in h["tools"]:
            objs.append({"type": "relationship", "spec_version": "2.1", "id": f"relationship--{_uid('rel', h['ip'] + a)}",
                         "created": _ts(h["first_seen"]), "modified": _ts(h["last_seen"]), "created_by_ref": ident,
                         "relationship_type": "indicates", "source_ref": iid, "target_ref": tool_id[a]})
    return jsonify({"type": "bundle", "id": f"bundle--{_uid('bundle', s['ref_day'] + request.full_path)}", "objects": objs})


ATOM_MAX = 500


@route("/feeds/new.atom", "Atom feed: one entry per IP seen for the first time in the last 7 days. CDN fronts left out.", "Feeds", FEED_PARAMS,
       example="/api/v1/feeds/new.atom?agent=artex",
       description=f"Newest first, {ATOM_MAX} entries at most. Dates have a one-day precision. Any feed reader can follow it; the host filters narrow it.")
def feed_atom() -> Response:
    s, rows = _feed_hosts()
    rows = sorted((h for h in rows if h["first_seen"] >= s["active_since"]), key=lambda h: (h["first_seen"], h["ip"]), reverse=True)[:ATOM_MAX]
    names = tools()
    me = escape(f"{SITE}{request.full_path.rstrip('?')}")
    out = ['<?xml version="1.0" encoding="utf-8"?>', '<feed xmlns="http://www.w3.org/2005/Atom">',
           "<title>offensive.agency · new hosts</title>",
           "<subtitle>IPs seen for the first time running an offensive AI agent</subtitle>",
           f'<link rel="self" type="application/atom+xml" href="{me}"/>', f'<link rel="alternate" type="text/html" href="{SITE}/"/>',
           f"<id>urn:uuid:{_uid('atom', request.full_path)}</id>", f"<updated>{s['ref_day']}T00:00:00Z</updated>",
           "<author><name>offensive.agency</name></author>", "<rights>CC BY 4.0</rights>"]
    for h in rows:
        agents = ", ".join(names[a]["name"] for a in h["tools"])
        level = "confirmed" if "confirmed" in h["tools"].values() else "probable"
        where = " · ".join(x for x in (h["country"], h["asn"], h["org"]) if x)
        seen = "Seen by ONYPHE. " if {"ctiscan", "ctiurl"} & set(h["sources"]) else ""
        title = f"{agents} · {h['ip']} · {h['country'] or '??'}"
        summary = f"{agents} ({level}) on {h['ip']}. {where}. {seen}First seen {h['first_seen']}."
        out += ["<entry>", f"<title>{escape(title)}</title>",
                f'<link rel="alternate" type="text/html" href="{SITE}/host/{h["ip"]}"/>',
                f"<id>urn:uuid:{_uid('atom-entry', h['ip'])}</id>",
                f"<published>{h['first_seen']}T00:00:00Z</published>", f"<updated>{h['first_seen']}T00:00:00Z</updated>",
                f"<summary>{escape(summary)}</summary>"]
        out += [f'<category term="{escape(a)}"/>' for a in h["tools"]]
        out.append("</entry>")
    out.append("</feed>")
    return _text("\n".join(out) + "\n", "application/atom+xml")


@route("/feeds/misp.json", "MISP event: one ip-dst attribute per IP and one domain attribute per name. CDN fronts left out.", "Feeds", FEED_PARAMS,
       description="to_ids is set on confirmed hosts only, and cleared on values that a MISP warning list holds (named in the comment). "
                   "Import with the MISP 'Add event > Import from > MISP JSON' form.")
def feed_misp() -> Response:
    s, rows = _feed_hosts()
    attrs: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    by_name = {d["name"]: d for d in _domains()}

    def warned(hits: list[dict[str, str]]) -> str:
        return " · MISP warning lists: " + ", ".join(x["name"] for x in hits) if hits else ""

    for h in rows:
        names = ", ".join(f"{tools()[a]['name']} ({lvl})" for a, lvl in h["tools"].items())
        wl = h.get("warninglists", [])
        attrs.append({"uuid": _uid("misp-ip", h["ip"]), "type": "ip-dst", "category": "Network activity", "value": h["ip"],
                      "to_ids": "confirmed" in h["tools"].values() and not wl,
                      "comment": f"{names} · {h['org'] or ''} {h['asn'] or ''}".strip() + warned(wl),
                      "first_seen": _ts(h["first_seen"]), "last_seen": _ts(h["last_seen"]),
                      "Tag": [{"name": f"offensive-agency:agent=\"{a}\""} for a in h["tools"]]})
        for d in h["domains"]:
            if d["name"] not in seen_names:
                seen_names.add(d["name"])
                dwl = by_name.get(d["name"], {}).get("warninglists", [])
                attrs.append({"uuid": _uid("misp-domain", d["name"]), "type": "domain", "category": "Network activity", "value": d["name"],
                              "to_ids": "confirmed" in d["tools"].values() and not dwl,
                              "comment": "serves " + ", ".join(tools()[a]["name"] for a in d["tools"]) + warned(dwl),
                              "Tag": [{"name": f"offensive-agency:agent=\"{a}\""} for a in d["tools"]]})
    return jsonify({"Event": {
        "uuid": _uid("misp-event", "offensive.agency" + request.full_path), "info": f"offensive.agency: offensive AI agents exposed on the Internet ({s['ref_day']})",
        "date": s["ref_day"], "threat_level_id": "3", "analysis": "2", "distribution": "3", "published": False,
        "Orgc": {"name": "offensive.agency", "uuid": _uid("misp-org", "offensive.agency")},
        "Tag": [{"name": "tlp:clear"}, {"name": "osint:source-type=\"automatic-collection\""}],
        "Attribute": attrs,
    }})


@route("/feeds/suricata.rules", "Suricata rules: one alert per agent on traffic towards its listed IPs. CDN fronts left out.", "Feeds", FEED_PARAMS,
       description="Signature identifiers start at 9400000 and are stable per agent. The revision is the number of collected days.")
def feed_suricata() -> Response:
    s, rows = _feed_hosts()
    out = [f"# offensive.agency · data to {s['ref_day']} · {ATTRIBUTION}",
           "# An exposed instance says nothing about who runs it or why: review before blocking."]
    for n, a in enumerate(tools()):
        ips = sorted(h["ip"] for h in rows if a in h["tools"])
        for chunk in range(0, len(ips), 400):
            part = ips[chunk: chunk + 400]
            out.append(f'alert ip $HOME_NET any -> [{",".join(part)}] any (msg:"offensive.agency exposed offensive AI agent {tools()[a]["name"]}"; '
                       f'reference:url,www.offensive.agency/agent/{a}; classtype:misc-activity; sid:{9400000 + n * 1000 + chunk // 400}; rev:{len(s["days"])};)')
    return _text("\n".join(out) + "\n")


# ── OpenAPI ──────────────────────────────────────────────────────────────
def openapi() -> dict[str, Any]:
    paths: dict[str, Any] = {}
    for e in ENDPOINTS:
        path = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", e["path"])
        params = [{"name": m, "in": "path", "required": True, "schema": {"type": "string"}} for m in re.findall(r"<(?:\w+:)?(\w+)>", e["path"])]
        for p in e["params"]:
            kind, desc, ex = PARAMS[p]
            schema: dict[str, Any] = {"type": "string"}
            if "|" in kind:
                schema["enum"] = kind.split("|")
            elif kind == "integer":
                schema = {"type": "integer"}
            elif kind == "date":
                schema["format"] = "date"
            elif kind == "boolean":
                schema["enum"] = ["1", "0"]
            params.append({"name": p, "in": "query", "description": desc, "example": ex, "schema": schema})
        text = e["path"].rsplit(".", 1)[-1] in ("txt", "csv", "ndjson", "rules")
        for m in e["methods"]:
            op: dict[str, Any] = {
                "operationId": e["name"] + ("" if m == "GET" else "_" + m.lower()), "summary": e["summary"], "tags": [e["tag"]],
                "parameters": params if m == "GET" else [p for p in params if p["in"] == "path"],
                "responses": {"200": {"description": "OK", "content": {"text/plain" if text else "application/json": {}}},
                              "400": {"$ref": "#/components/responses/Error"}, "404": {"$ref": "#/components/responses/Error"}},
            }
            if e["description"]:
                op["description"] = e["description"]
            if m == "POST":
                op["requestBody"] = {"required": True, "content": {
                    "application/json": {"schema": {"type": "object", "properties": {"indicators": {"type": "array", "items": {"type": "string"}}}},
                                         "example": {"indicators": ["49.51.141.166", "artex.h1xx.net", "5.39.0.0/16"]}},
                    "text/plain": {"example": "49.51.141.166\nartex.h1xx.net\n"}}}
            paths.setdefault(path, {})[m.lower()] = op
    return {
        "openapi": "3.1.0",
        "info": {"title": "offensive.agency API", "version": API_VERSION,
                 "description": "Offensive AI agents exposed on the Internet. Read-only, no key. " + ATTRIBUTION,
                 "license": {"name": "CC BY 4.0 (data)", "url": "https://creativecommons.org/licenses/by/4.0/"}},
        "externalDocs": {"description": "Source code (AGPL-3.0-or-later)", "url": SOURCE},
        "servers": [{"url": SITE + "/api/v1"}],
        "paths": paths,
        "components": {"responses": {"Error": {"description": "Error", "content": {"application/json": {"schema": {
            "type": "object", "properties": {"error": {"type": "object", "properties": {
                "status": {"type": "integer"}, "code": {"type": "string"}, "message": {"type": "string"}}}}}}}}}},
    }


def register(app: Any, hosts_of: Callable[..., Any], summary: Callable[[], Any], stamp: Callable[[], str]) -> None:
    _deps.update(hosts_of=hosts_of, summary=summary, stamp=stamp)
    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
    app.register_blueprint(bp)
