"""Pull the raw ONYPHE exports of one collection into a raw directory.

100 % passive: only the ONYPHE API is queried, through the ``onyphe`` CLI.
Nothing is ever sent to the tracked hosts.
"""
from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

from .default import get_config
from .default.logging import get_logger
from .signatures import load_sigs, tools

logger = get_logger("fetch")

FIELDS = ("ip.dest,ip.asn,ip.organization,ip.country,tcp.dest,services.count,services.port,app.tls,app.device,"
          "http.code,html.title.raw,favicon.data.md5,cert.subject.cn,cert.issuer.cn,cert.fingerprint.md5,"
          "http.body.data.md5,hhhash.fingerprint.md5,dns.reverse.hostname,component.product,component.cpe,tag")
# ctiurl is keyed by host name: the name and the URL replace the certificate fields
URL_FIELDS = ("ip.dest,ip.asn,ip.organization,ip.country,tcp.dest,app.tls,app.device,http.hostname,http.url,http.code,"
              "html.title.raw,favicon.data.md5,cert.subject.cn,cert.issuer.cn,component.product,services.count,tag")
BATCH = 30  # IPs per co-hosting query (flat OR)


class OnypheError(RuntimeError):
    """The ONYPHE API refused a query (licence limit, bad key, denied field...)."""


def _api_error(out: Path, stderr: bytes) -> str:
    """Return the error text of a failed call, or '' when the output is a normal export."""
    head = out.read_bytes()[:2000] if out.exists() else b""
    for blob in (stderr, head):
        text = blob.decode("utf-8", "replace")
        if '"status":"nok"' in text.replace(" ", "") or text.lstrip().startswith("ERROR"):
            m = re.search(r'"text"\s*:\s*"([^"]*)"', text)
            return m.group(1) if m else text.strip()[:300]
    return ""


SEARCH_CEILING = 10000  # the Search API never returns more than this for one query
_use_search = False     # set when the licence has no Export API


def _window_days() -> int:
    """Number of days covered by the configured window (-since:30d, -since:4w, -since:1M)."""
    m = re.search(r"-since:(\d+)([dwM])", get_config("generic", "onyphe_window"))
    if not m:
        return 30
    return int(m.group(1)) * {"d": 1, "w": 7, "M": 30}[m.group(2)]


def _run(args: list[str], out: Path | None, retries: int = 3) -> bytes:
    """Run the ONYPHE CLI. Output goes to ``out`` (appended) or is returned. Raises OnypheError."""
    cmd = [get_config("generic", "onyphe_bin"), *args]
    error = ""
    for attempt in range(1, retries + 1):
        tmp = out.with_suffix(".part") if out else None
        if tmp:
            with tmp.open("wb") as f:
                proc = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, check=False)
            data = b""
        else:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            data = proc.stdout
        error = _api_error(tmp, proc.stderr) if tmp else _api_error(Path("/nonexistent"), proc.stderr + data[:2000])
        if not error and proc.returncode == 0:
            if tmp and out:
                with out.open("ab") as dst, tmp.open("rb") as src:
                    for chunk in iter(lambda: src.read(1 << 20), b""):
                        dst.write(chunk)
                tmp.unlink()
            return data
        if tmp:
            tmp.unlink(missing_ok=True)
        error = error or proc.stderr.decode("utf-8", "replace").strip()[:300] or f"exit code {proc.returncode}"
        if not re.search(r"429|rate|quota|timeout|timed out|Unknown error|50\d", error, re.I):
            break  # a refusal: retrying is useless
        time.sleep(5 * attempt)
    raise OnypheError(f"{error} | {args[-1][:200]}")


_date_suffix: str | None = None


def _dated(fields: str) -> str:
    """Add ``@timestamp`` to a field list when the API accepts it.

    CLI 4.20.2 drops ``@timestamp`` from a ``-fields`` answer and rewrites ``seen_date`` to the
    current day unless ``@timestamp`` is asked for. Older setups return it unasked and refuse
    the explicit request ("Filter access denied"). One probe per run decides.
    """
    global _date_suffix
    if _date_suffix is None:
        probe = f'category:ctiscan app.device:"offensive agent" -dayago:1 -fields:ip.dest,@timestamp'
        try:
            _run(["-size", "1", "-maxpage", "1", "-search", probe], None)
            _date_suffix = ",@timestamp"
        except OnypheError as e:
            if "Filter access denied" not in str(e) and "no results found" not in str(e):
                raise
            _date_suffix = ""
        logger.info("date field: %s", "@timestamp requested explicitly" if _date_suffix else "returned by default")
    return fields + _date_suffix


def _count(oql: str) -> int:
    data = _run(["-count", "-search", oql], None)
    m = re.search(rb'"total"\s*:\s*(\d+)', data)
    return int(m.group(1)) if m else 0


def _search(base: str, fields: str, out: Path) -> None:
    """Search API fallback: one page of 10 000 at most, so large queries are cut per day."""
    window = get_config("generic", "onyphe_window")
    total = _count(f"{base} {window}")
    if not total:
        return  # the CLI reports an empty search as an error: do not send it
    if total <= SEARCH_CEILING:
        _page(f"{base} {window} -fields:{fields}", out)
        return
    for day in range(_window_days()):
        oql = f"{base} -dayago:{day}"
        n = _count(oql)
        if n > SEARCH_CEILING:
            logger.warning("more than %s documents in one day, truncated: %s", SEARCH_CEILING, oql)
        if n:
            _page(f"{oql} -fields:{fields}", out)


def _page(oql: str, out: Path) -> None:
    """One Search API page. An empty answer is not a refusal."""
    try:
        _run(["-size", str(SEARCH_CEILING), "-maxpage", "1", "-search", oql], out)
    except OnypheError as e:
        if "no results found" not in str(e):
            raise


def export(query: str, out: Path, category: str = "ctiscan") -> int:
    """Fetch every document of one query into ``out``. Returns the number of documents.

    Uses the Export API. When the licence does not include it ("API access denied"),
    switches to the Search API for the rest of the run. Raises OnypheError when ONYPHE
    refuses the query: carrying on would only store an empty collection.
    """
    global _use_search
    out.parent.mkdir(parents=True, exist_ok=True)
    out.unlink(missing_ok=True)
    window = get_config("generic", "onyphe_window")
    fields = _dated(URL_FIELDS if category == "ctiurl" else FIELDS)
    base = f"category:{category} {query}"
    if not _use_search:
        try:
            _run(["-export", f"{base} {window} -fields:{fields}"], out)
        except OnypheError as e:
            if "API access denied" not in str(e):
                raise
            logger.warning("Export API not included in this licence: using the Search API (slower, cut per day above %s documents)", SEARCH_CEILING)
            _use_search = True
    if _use_search:
        out.unlink(missing_ok=True)
        _search(base, fields, out)
    if not out.exists():
        out.touch()
    return sum(1 for line in out.open("rb") if b'"@category"' in line)


def fetch_fingerprints(raw: Path) -> None:
    """Run every fingerprint on ctiscan (IPs), then on ctiurl (host names)."""
    for category, base in (("ctiscan", raw), ("ctiurl", raw / "ctiurl")):
        n = export(load_sigs()["device_tag"], base / "device.ndjson", category=category)
        logger.info("%s device tag: %s documents", category, n)
        for slug, spec in tools().items():
            for ind in spec["indicators"]:
                if category == "ctiurl" and (ind["family"] == "cert" or ind.get("ctiurl") is False):
                    continue  # ctiurl certificates belong to the front, measured at 0 on 2026-11-22
                n = export(ind["query"], base / slug / f"{ind['name']}.ndjson", category=category)
                logger.info("%s %s/%s: %s documents", category, slug, ind["name"], n)


def fetch_cohost(raw: Path, ips: list[str]) -> None:
    ips = sorted(ips)
    for i in range(0, len(ips), BATCH):
        query = " ".join(f"?ip.dest:{ip}" for ip in ips[i:i + BATCH])
        export(query, raw / "cohost" / f"batch_{i // BATCH:04d}.ndjson")
    logger.info("co-hosting: %s IPs in %s batches", len(ips), (len(ips) + BATCH - 1) // BATCH)
