"""Post the IPs seen for the first time on a Mastodon account.

Called at the end of every collection. An IP is posted once: the set ``notified`` (config
database) remembers what was already announced. The first run with a token only fills that
set, so that turning the feature on does not post the whole history.

IPs known to ONYPHE go in one thread that credits ONYPHE. IPs that only the external source
saw go in a separate thread, without any source line. Shared CDN fronts and confirmed false
positives (signatures/false_positives.yaml) are never posted.

Configuration (``config/generic.json``): ``mastodon_url``, ``mastodon_token`` (empty = off),
``mastodon_visibility``, ``mastodon_max_posts``. A failure is never fatal for a collection.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

from .db import client
from .default.config import get_config
from .default.logging import get_logger
from .signatures import load_false_positives, tools

logger = get_logger("notify")

LIMIT = 480          # characters per post (the usual server limit is 500)
PAUSE = 1.0          # seconds between two posts
TAGS = "#CTI #ThreatIntel"
ONYPHE_SOURCES = {"ctiscan", "ctiurl"}


class NotifyError(RuntimeError):
    """The Mastodon server refused a post. Never fatal for a collection."""


def _conf(entry: str, default: Any = "") -> Any:
    value = get_config("generic", entry, quiet=True)
    return default if value in (None, "") else value


def _account() -> tuple[str, str] | None:
    token = str(_conf("mastodon_token")).strip()
    if not token:
        return None
    url = str(_conf("mastodon_url")).strip().rstrip("/")
    if not url.startswith("https://"):
        raise NotifyError("mastodon_url must be an https URL")
    return url, token


def _post(url: str, token: str, text: str, visibility: str, reply_to: str = "") -> str:
    form = {"status": text, "visibility": visibility, "language": "en"}
    if reply_to:
        form["in_reply_to_id"] = reply_to
    req = urllib.request.Request(f"{url}/api/v1/statuses", data=urllib.parse.urlencode(form).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {token}", "Idempotency-Key": uuid.uuid4().hex,
                                          "User-Agent": "offensive.agency notifier", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return str(json.loads(r.read())["id"])
    except urllib.error.HTTPError as e:
        raise NotifyError(f"HTTP {e.code}") from e
    except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as e:
        raise NotifyError(type(e).__name__) from e


def _name(slug: str) -> str:
    return str((tools().get(slug) or {}).get("name") or slug)


def compose(hosts: dict[str, dict[str, Any]], onyphe: bool, siteurl: str) -> list[tuple[str, list[str]]]:
    """Posts of one thread, as (text, IPs it carries). Hosts are grouped by agent."""
    groups: dict[str, list[str]] = {}
    for ip in sorted(hosts, key=lambda x: tuple(int(p) if p.isdigit() else 0 for p in x.split("."))):
        h = hosts[ip]
        slugs = sorted(h["tools"], key=_name)
        line = f"{ip} {h.get('country') or '??'}"
        if len(slugs) > 1:
            line += " +" + ",".join(_name(s) for s in slugs[1:])
        groups.setdefault(_name(slugs[0]) if slugs else "Unknown", []).append(f"{ip}\t{line}")
    head = f"{len(hosts)} new IP{'s' if len(hosts) > 1 else ''} running an offensive AI agent"
    foot = ("Source: ONYPHE\n" if onyphe else "") + f"{siteurl} {TAGS}"
    posts: list[tuple[str, list[str]]] = []
    body: list[str] = []
    ips: list[str] = []

    def flush() -> None:
        if ips:
            posts.append(("\n".join([head, ""] + body + ["", foot]), list(ips)))
        body.clear()
        ips.clear()

    room = LIMIT - len(head) - len(foot) - 14  # blank lines, and the (n/m) counter
    for agent in sorted(groups):
        title = agent
        for entry in groups[agent]:
            ip, line = entry.split("\t", 1)
            extra = (len(title) + 1 if title else 0) + len(line) + 1
            if sum(len(x) + 1 for x in body) + extra > room:
                flush()
                title = agent  # repeat the agent name at the top of the next post
            if title:
                body.append(title)
                title = ""
            body.append(line)
            ips.append(ip)
    flush()
    if len(posts) > 1:
        posts = [(text.replace(head, f"{head} ({n}/{len(posts)})", 1), p) for n, (text, p) in enumerate(posts, 1)]
    return posts


def run(hosts: dict[str, dict[str, Any]], dry: bool = False) -> int:
    """Announce the IPs of this collection that were never announced. Returns the number of posts sent."""
    rc = client("config")
    known = rc.smembers("notified")
    new = {ip: h for ip, h in hosts.items() if ip not in known}
    # shared CDN fronts are left out, as in the feeds: the address is not the host
    cdn = [ip for ip, h in new.items() if h.get("kind") == "cdn"]
    if cdn and not dry:
        rc.sadd("notified", *cdn)
    for ip in cdn:
        new.pop(ip)
    # confirmed false positives are skipped without being marked: if one is taken off the list, it is announced then
    for ip in load_false_positives()["ips"]:
        new.pop(ip, None)
    account = None if dry else _account()
    if not dry and (account is None or not rc.get("notified:init")):
        # feature off, or first run with a token: remember everything, announce nothing
        if new:
            rc.sadd("notified", *new)
        if account is not None:
            rc.set("notified:init", "1")
            logger.info("first run: %s IPs marked as already announced, nothing posted", len(new))
        return 0
    if not new:
        return 0
    siteurl = str(_conf("siteurl", "https://offensive.agency")).rstrip("/")
    visibility = str(_conf("mastodon_visibility", "public"))
    budget = int(_conf("mastodon_max_posts", 10))
    threads = [({ip: h for ip, h in new.items() if ONYPHE_SOURCES & set(h.get("sources", []))}, True),
               ({ip: h for ip, h in new.items() if not ONYPHE_SOURCES & set(h.get("sources", []))}, False)]
    sent = 0
    for group, onyphe in threads:
        if not group:
            continue
        posts = compose(group, onyphe, siteurl)
        if dry:
            for text, _ in posts:
                print(text, f"\n--- {len(text)} characters ---\n")
            sent += len(posts)
            continue
        assert account is not None
        parent = ""
        for n, (text, ips) in enumerate(posts):
            if sent >= budget:
                left = [ip for _, p in posts[n:] for ip in p]
                rc.sadd("notified", *left)
                logger.warning("post budget reached: %s IPs not announced, see the site", len(left))
                break
            try:
                # the first post of a thread is public, the following ones stay out of the public timelines
                parent = _post(account[0], account[1], text, visibility if not parent else "unlisted", parent)
            except NotifyError as e:
                logger.warning("Mastodon refused a post (%s): the remaining IPs will be announced by the next run", e)
                return sent
            rc.sadd("notified", *ips)
            sent += 1
            time.sleep(PAUSE)
    return sent
