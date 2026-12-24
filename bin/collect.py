#!/usr/bin/env python3
"""Run one collection: fetch from ONYPHE, classify, store, rebuild the statistics.

    poetry run collect                       # full run, raw files in data/raw/<today>/
    poetry run collect --external            # same, and also query the external source (once a day is enough)
    poetry run collect --no-post             # same as a full run, without the Mastodon announcement
    poetry run collect --raw <dir> --no-fetch   # ingest an existing raw directory (seed, replay)
    poetry run collect --seed-graph          # build the relationship graph from the stored records, then stop
    poetry run collect --refresh-stats       # rebuild the statistics only (after editing false_positives.yaml)

Meant for a daily cron. Raw files are kept: they are the proof behind every record.
"""
from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
from pathlib import Path

from agentlook import external, fetch, ingest, notify, stats, store, warninglists
from agentlook.default import get_homedir
from agentlook.default.logging import get_logger

logger = get_logger("collect")


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect exposed offensive AI agents from ONYPHE ctiscan.")
    parser.add_argument("--raw", type=Path, help="Raw directory (default: data/raw/<today>)")
    parser.add_argument("--no-fetch", action="store_true", help="Do not query ONYPHE, ingest the raw directory as is")
    parser.add_argument("--external", action="store_true",
                        help="Also query the external source (missing complete days only). Without it, that source is not "
                             "queried; the days already fetched are still ingested")
    parser.add_argument("--no-post", action="store_true", help="Do not announce the new IPs on Mastodon (they are announced by the next run)")
    parser.add_argument("--seed-graph", action="store_true",
                        help="Build the relationship graph from the records already stored, without collecting. "
                             "Safe to run again: relations are merged, never deleted")
    parser.add_argument("--refresh-stats", action="store_true",
                        help="Rebuild the statistics from the stored records, without collecting: run it after editing "
                             "signatures/false_positives.yaml, then restart the website")
    args = parser.parse_args()
    if args.refresh_stats:
        s = stats.build()
        logger.info("statistics rebuilt: active=%s total=%s (%s false positives listed)", s.get("active"), s.get("total"),
                    len(store.fp_ips()) + len(store.fp_domains()))
        return
    if args.seed_graph:
        n = store.rebuild_relations()
        store.client("config").hset("meta", mapping={"relations_since": store.meta().get("relations_since") or date.today().isoformat()})
        logger.info("relationship graph: %s relations written from the stored records", n)
        return
    raw = args.raw or get_homedir() / "data" / "raw" / date.today().isoformat()

    try:
        if not args.no_fetch:
            fetch.fetch_fingerprints(raw)
    except fetch.OnypheError as e:
        logger.error("ONYPHE refused a query, nothing stored: %s", e)
        raise SystemExit(1) from e
    if args.external and not args.no_fetch:
        try:
            logger.info("external source: %s rows fetched", external.fetch(raw))
        except external.ExternalError as e:
            # a second source: its failure must not cost the ONYPHE collection
            logger.warning("external source skipped: %s", e)
    hosts, decoys = ingest.classify(raw)
    logger.info("%s tracked IPs, %s decoys dropped", len(hosts), len(decoys))
    domains = ingest.domains(raw, hosts, decoys)
    for ip in decoys:
        hosts.pop(ip, None)
    logger.info("%s host names from ctiurl, %s tracked IPs in total", len(domains), len(hosts))
    only = ingest.external(raw, hosts, decoys, domains)
    for ip in decoys:
        hosts.pop(ip, None)
    logger.info("%s IPs seen by the external source only", only)
    if not args.no_fetch:
        try:
            fetch.fetch_cohost(raw, list(hosts))
        except fetch.OnypheError as e:
            logger.error("ONYPHE refused a co-hosting query, nothing stored: %s", e)
            raise SystemExit(1) from e
    services = ingest.cohost(raw, hosts)
    late = [ip for ip, h in hosts.items() if h.pop("_decoy", False)]
    for ip in late:
        hosts.pop(ip)
        services.pop(ip, None)
        decoys.add(ip)
    if late:
        logger.info("%s IPs of the external source dropped: ONYPHE knows them as decoys", len(late))
    # a record without an observation day cannot be placed in time: leave it out, loudly
    undated = [ip for ip, h in hosts.items() if not h["last_seen"][:1].isdigit() or h["last_seen"] == "0000"]
    for ip in undated:
        hosts.pop(ip)
        services.pop(ip, None)
    for name in [n for n, d in domains.items() if d["last_seen"] == "0000"]:
        domains.pop(name)
    for d in domains.values():
        d["ips"] = [ip for ip in d["ips"] if ip in hosts]
    if len(undated) > len(hosts) // 100:
        logger.error("%s IPs of %s have no dated document: the raw files carry no @timestamp, nothing stored",
                     len(undated), len(undated) + len(hosts))
        raise SystemExit(1)
    if undated:
        logger.warning("%s IPs without any dated document left out: %s ...", len(undated), ", ".join(undated[:5]))
    try:
        warninglists.apply(hosts, domains)  # before save, so that the website never shows the new records untagged
    except Exception as e:  # information only: it must never cost a collection
        logger.warning("MISP warning lists skipped: %s", e)
    store.save(hosts, services, {"last_ingest": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                 "raw_dir": str(raw), "decoys_dropped": str(len(decoys))}, domains)
    s = stats.build()
    if not args.no_post:
        try:
            logger.info("Mastodon: %s posts sent", notify.run(hosts))
        except Exception as e:  # an announcement must never cost a collection
            logger.warning("Mastodon skipped: %s", e)
    logger.info("stored. active=%s total=%s multi=%s c2=%s", s.get("active"), s.get("total"), s.get("multi"), s.get("with_c2"))


if __name__ == "__main__":
    main()
