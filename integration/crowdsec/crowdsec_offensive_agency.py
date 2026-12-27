#!/usr/bin/env python3
"""Import the Offensive Agency feed into an existing CrowdSec installation."""

import argparse
from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields
from datetime import UTC, datetime, timedelta
import fcntl
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import yaml


MAX_FEED_BYTES = 16 << 20
MAX_IPS = 100_000
DURATION_PART = re.compile(r"(\d+(?:\.\d+)?)(ns|us|µs|μs|ms|s|m|h)")


def duration_seconds(value: str) -> float:
    factors = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "μs": 1e-6,
               "ms": 1e-3, "s": 1, "m": 60, "h": 3600}
    parts = list(DURATION_PART.finditer(value))
    if not parts or "".join(part.group() for part in parts) != value:
        raise ValueError(f"invalid duration: {value!r} (use e.g. 120s, 5m or 4h)")
    return sum(float(part[1]) * factors[part[2]] for part in parts)


@dataclass(frozen=True)
class Config:
    feed_url: str = "https://www.offensive.agency/api/v1/feeds/ips.txt"
    lookback_days: int = 60
    duration: str = "4h"
    reason: str = "offensive-agency"
    batch: int = 500
    cscli: str = "/usr/bin/cscli"
    crowdsec_config: str = "/etc/crowdsec/config.yaml"
    state_dir: str = "/var/lib/crowdsec-offensive-agency"
    http_timeout: str = "120s"
    import_timeout: str = "5m"


class ConfigLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise ValueError(f"invalid or duplicate configuration key: {key!r}")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def load_config(path: Path) -> Config:
    with path.open(encoding="utf-8") as source:
        values = yaml.load(source, Loader=ConfigLoader)
    if not isinstance(values, dict):
        raise ValueError("configuration must be a YAML mapping in one document")
    unknown = values.keys() - {field.name for field in fields(Config)}
    if unknown:
        raise ValueError(f"unknown configuration keys: {', '.join(sorted(unknown))}")
    config = Config(**values)
    for field in fields(config):
        expected = int if field.name in {"lookback_days", "batch"} else str
        if type(getattr(config, field.name)) is not expected:
            raise ValueError(f"{field.name} must be {expected.__name__}")
    url = urlsplit(config.feed_url)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.query or url.fragment or any(char.isspace() for char in config.feed_url)):
        raise ValueError("feed_url must be HTTPS without credentials, query or fragment")
    if not 1 <= config.lookback_days <= 3660 or not 1 <= config.batch <= 10000:
        raise ValueError("lookback_days must be 1..3660 and batch must be 1..10000")
    if not config.reason.strip() or duration_seconds(config.duration) <= 3 * 3600:
        raise ValueError("reason cannot be empty and duration must exceed three hours")
    if not 0 < duration_seconds(config.http_timeout) <= 120:
        raise ValueError("http_timeout must be in (0, 120s]")
    if not 0 < duration_seconds(config.import_timeout) <= 300:
        raise ValueError("import_timeout must be in (0, 5m]")
    for path_value in (config.cscli, config.crowdsec_config, config.state_dir):
        if not Path(path_value).is_absolute():
            raise ValueError(f"path must be absolute: {path_value!r}")
    return config


def feed_url(config: Config, now: datetime) -> str:
    cutoff = now.astimezone(UTC).date() - timedelta(days=config.lookback_days)
    return config.feed_url + "?" + urlencode({
        "scope": "all", "level": "confirmed", "include_cdn": "0",
        "last_seen_from": cutoff.isoformat(),
    })


def parse_feed(body: str) -> list[str]:
    ips = {}
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if len(line) > 65535 or "%" in line:
            raise ValueError(f"invalid IP in feed: {line[:100]!r}")
        ip = ipaddress.ip_address(line)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast:
            raise ValueError(f"non-public IP in feed: {line!r}")
        ips[str(ip)] = None
        if len(ips) > MAX_IPS:
            raise ValueError(f"feed exceeds {MAX_IPS} unique IPs")
    return list(ips)


@dataclass(frozen=True)
class Cache:
    # Keep the original cache keys so existing Go installations can be upgraded.
    URL: str
    ETag: str
    Body: str


def read_cache(path: Path) -> Cache | None:
    try:
        with path.open("rb") as source:
            raw = source.read(2 * MAX_FEED_BYTES + 1)
        if len(raw) > 2 * MAX_FEED_BYTES:
            return None
        cached = Cache(**json.loads(raw))
        if not all(isinstance(value, str) for value in asdict(cached).values()):
            return None
        if len(cached.Body.encode("utf-8")) > MAX_FEED_BYTES:
            return None
        parse_feed(cached.Body)
        return cached
    except (OSError, ValueError, TypeError):
        return None


def write_cache(path: Path, cache: Cache) -> None:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     prefix=".feed-", delete=False) as target:
        temporary = Path(target.name)
        try:
            json.dump(asdict(cache), target)
            target.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("feed redirects are not accepted")


@contextmanager
def http_deadline(seconds: float):
    # A socket timeout alone lets a server keep a slow response open indefinitely.
    def expired(signum, frame):
        raise TimeoutError("feed request exceeded http_timeout")

    previous_handler = signal.signal(signal.SIGALRM, expired)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
        signal.setitimer(signal.ITIMER_REAL, *previous_timer)


def fetch(config: Config, url: str, previous: Cache | None, opener=None) -> Cache:
    headers = {"User-Agent": "crowdsec-offensive-agency"}
    if previous and previous.URL == url and previous.ETag:
        headers["If-None-Match"] = previous.ETag
    request = Request(url, headers=headers)
    opener = opener or build_opener(NoRedirect())
    timeout = duration_seconds(config.http_timeout)
    with http_deadline(timeout):
        try:
            response = opener.open(request, timeout=timeout)
        except HTTPError as error:
            response = error
        with response:
            if response.code == 304:
                if "If-None-Match" not in headers:
                    raise ValueError("unexpected 304 without a matching cache")
                return previous
            if response.code != 200:
                raise ValueError(f"feed returned HTTP {response.code}")
            raw = response.read(MAX_FEED_BYTES + 1)
            if len(raw) > MAX_FEED_BYTES:
                raise ValueError("feed exceeds 16 MiB")
            return Cache(url, response.headers.get("ETag", ""), raw.decode("utf-8"))


def synchronize(config: Config, now: datetime, dry_run: bool = False, opener=None) -> None:
    state = Path(config.state_dir)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(state / "sync.lock", os.O_CREAT | os.O_RDWR, 0o600), "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("another synchronization is running") from error
        path = state / "feed.json"
        cache = fetch(config, feed_url(config, now), read_cache(path), opener)
        ips = parse_feed(cache.Body)
        logging.info("validated %d IPs (last %d days); dry_run=%s",
                     len(ips), config.lookback_days, dry_run)
        if dry_run:
            return
        if ips:
            command = [config.cscli, "--config", config.crowdsec_config, "decisions", "import",
                       "--input", "-", "--format", "values", "--scope", "Ip", "--type", "ban",
                       "--duration", config.duration, "--reason", config.reason,
                       "--batch", str(config.batch)]
            try:
                subprocess.run(command, input="\n".join(ips) + "\n", text=True, check=True,
                               timeout=duration_seconds(config.import_timeout))
            except (subprocess.SubprocessError, OSError) as error:
                raise ValueError("cscli import failed (some batches may already be applied)") from error
        write_cache(path, cache)


def main() -> int:
    if sys.version_info < (3, 13):
        print("Python 3.13 or newer is required", file=sys.stderr)
        return 1
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path,
                        default=Path("/etc/crowdsec-offensive-agency/config.yaml"))
    parser.add_argument("--dry-run", action="store_true",
                        help="validate without importing decisions or updating the feed cache")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    def terminate(signum, frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    try:
        synchronize(load_config(args.config), datetime.now(UTC), args.dry_run)
    except (OSError, ValueError, URLError, yaml.YAMLError) as error:
        logging.error("%s", error)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
