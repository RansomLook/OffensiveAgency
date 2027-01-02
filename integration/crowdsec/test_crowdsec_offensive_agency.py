"""Connector tests use a fake HTTP feed and cscli, never a live firewall."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
import fcntl
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit

import crowdsec_offensive_agency as connector
import yaml


BODY = "1.1.1.1\n1.1.1.1\n2606:4700:4700::1111\n"


class Response(io.BytesIO):
    def __init__(self, body, code=200, headers=None):
        super().__init__(body)
        self.code = code
        self.headers = headers or {}


class Feed:
    def __init__(self):
        self.code = 200
        self.body = BODY.encode()
        self.requests = []

    def open(self, request, timeout):
        self.requests.append(request)
        headers = {"ETag": '"feed-1"'}
        response = Response(self.body, self.code, headers)
        if self.code != 200:
            raise HTTPError(request.full_url, self.code, "test response", headers, response)
        return response


class ConfigurationTests(unittest.TestCase):
    def test_invalid_configuration(self):
        for value in (
            "unknown_key: 1", "duration: 3h", "duration: forever", "lookback_days: 0",
            "batch: -1", "batch: true", "reason: ''", "http_timeout: 0s",
            "http_timeout: 121s", "import_timeout: 6m", "cscli: relative",
            "state_dir: null", "feed_url: http://example.com", "[]", "",
            "feed_url: https://example.com/?scope=active", "feed_url: https://user@example.com",
            "{}\n---\n{}", "batch: 500\nbatch: 100",
            "cscli: !!python/object/apply:os.system ['false']",
        ):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "config.yaml"
                path.write_text(value)
                with self.assertRaises((ValueError, yaml.YAMLError)):
                    connector.load_config(path)

    def test_shipped_configuration_and_utc_cutoff(self):
        config = connector.load_config(Path(__file__).with_name("config.yaml"))
        self.assertEqual(config, connector.Config())
        now = datetime(2026, 1, 1, 0, 30, tzinfo=timezone(timedelta(hours=2)))
        query = parse_qs(urlsplit(connector.feed_url(config, now)).query)
        self.assertEqual(query, {"scope": ["all"], "level": ["confirmed"],
                                 "include_cdn": ["0"], "last_seen_from": ["2025-11-01"]})

    def test_sixty_day_boundary_uses_last_observation(self):
        now = datetime(2026, 12, 27, 12, tzinfo=UTC)
        query = parse_qs(urlsplit(connector.feed_url(connector.Config(), now)).query)
        self.assertEqual(query["last_seen_from"], ["2026-10-28"])
        self.assertNotIn("first_seen_from", query)
        self.assertEqual(parse_qs(urlsplit(connector.feed_url(
            replace(connector.Config(), lookback_days=30), now)).query)["last_seen_from"],
            ["2026-11-27"])

    def test_compound_duration(self):
        self.assertEqual(connector.duration_seconds("1h30m0.5s"), 5400.5)


class FeedTests(unittest.TestCase):
    def test_validation_and_normalization(self):
        self.assertEqual(connector.parse_feed(
            "# comment\r\n1.1.1.1\r\n::ffff:1.1.1.1\n2606:4700:4700::1111\n\n"),
            ["1.1.1.1", "2606:4700:4700::1111"])
        self.assertEqual(connector.parse_feed("\n# no matches\n"), [])
        for value in ("1.1.1.1\n<html>error</html>", "1.1.1.0/24", "10.0.0.1", "::1",
                      "224.0.0.1", "ff02::1", "2606:4700:4700::1111%eth0", "100.64.0.1",
                      "::ffff:10.0.0.1", "192.0.2.1", "1" * 65536):
            with self.subTest(value=value[:100]), self.assertRaises(ValueError):
                connector.parse_feed(value)
        with patch.object(connector, "MAX_IPS", 1):
            self.assertEqual(connector.parse_feed("1.1.1.1\n1.1.1.1"), ["1.1.1.1"])
            with self.assertRaises(ValueError):
                connector.parse_feed("1.1.1.1\n9.9.9.9")

    def test_redirect_rejected(self):
        with self.assertRaisesRegex(ValueError, "redirect"):
            connector.NoRedirect().redirect_request(None, None, 302, "", {}, "http://example.com")

    def test_total_http_timeout_and_signal_restoration(self):
        class SlowFeed:
            def open(self, request, timeout):
                time.sleep(2)
                raise AssertionError("HTTP deadline was not enforced")

        before = signal.getsignal(signal.SIGALRM)
        with self.assertRaises(TimeoutError):
            connector.fetch(replace(connector.Config(), http_timeout="0.01s"),
                            "https://example.com/", None, SlowFeed())
        self.assertEqual(signal.getsignal(signal.SIGALRM), before)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))


class SynchronizationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.state = Path(self.temporary.name)
        self.cache_path = self.state / "feed.json"
        self.cscli = self.state / "fake cscli"
        self.cscli.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$@" > "$CAPTURE_DIR/args"\n'
            'cat > "$CAPTURE_DIR/input"\necho called >> "$CAPTURE_DIR/calls"\n'
            'exit "${IMPORT_EXIT:-0}"\n')
        self.cscli.chmod(0o700)
        self.environment = patch.dict(os.environ, {"CAPTURE_DIR": str(self.state), "IMPORT_EXIT": "0"})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.config = replace(connector.Config(), state_dir=str(self.state), cscli=str(self.cscli))
        self.now = datetime(2026, 12, 27, 12, tzinfo=UTC)
        self.feed = Feed()

    def run_sync(self, dry_run=False):
        connector.synchronize(self.config, self.now, dry_run, self.feed)

    def calls(self):
        path = self.state / "calls"
        return path.read_text().splitlines() if path.exists() else []

    def test_dry_run(self):
        self.run_sync(True)
        self.assertFalse(self.cache_path.exists())
        self.assertEqual(self.calls(), [])

    def test_import_and_304_renewal(self):
        self.run_sync()
        self.assertEqual((self.state / "input").read_text(), "1.1.1.1\n2606:4700:4700::1111\n")
        self.assertEqual((self.state / "args").read_text().splitlines(), [
            "--config", self.config.crowdsec_config, "decisions", "import", "--input", "-",
            "--format", "values", "--scope", "Ip", "--type", "ban", "--duration", "4h",
            "--reason", "offensive-agency", "--batch", "500"])
        self.feed.code = 304
        self.run_sync()
        self.assertEqual(self.feed.requests[-1].get_header("If-none-match"), '"feed-1"')
        self.assertEqual(self.calls(), ["called", "called"])

    def test_invalid_response_preserves_cache_and_never_uses_stale_data(self):
        self.run_sync()
        before = self.cache_path.read_bytes()
        for code, body in ((503, b"unavailable"), (200, b"1.1.1.1\nnot an IP"),
                           (200, b" " * (connector.MAX_FEED_BYTES + 1)), (200, b"\xff")):
            with self.subTest(code=code, body_length=len(body)):
                self.feed.code, self.feed.body = code, body
                with self.assertRaises(ValueError):
                    self.run_sync()
                self.assertEqual(self.calls(), ["called"])
                self.assertEqual(self.cache_path.read_bytes(), before)
        with patch.object(self.feed, "open", side_effect=URLError("connection failed")):
            with self.assertRaises(URLError):
                self.run_sync()
        self.assertEqual(self.calls(), ["called"])

    def test_import_failure_is_reported_without_updating_cache(self):
        with patch.dict(os.environ, {"IMPORT_EXIT": "7"}):
            with self.assertRaisesRegex(ValueError, "cscli import failed"):
                self.run_sync()
        self.assertFalse(self.cache_path.exists())
        self.run_sync()
        self.assertTrue(self.cache_path.exists())

    def test_import_timeout_is_reported_without_updating_cache(self):
        with patch.object(connector.subprocess, "run", side_effect=subprocess.TimeoutExpired("cscli", 1)):
            with self.assertRaisesRegex(ValueError, "cscli import failed"):
                self.run_sync()
        self.assertFalse(self.cache_path.exists())

    def test_empty_feed_imports_nothing(self):
        self.feed.body = b""
        self.run_sync()
        self.assertEqual(self.calls(), [])
        self.assertEqual(connector.read_cache(self.cache_path).Body, "")

    def test_new_window_and_corrupt_cache_cannot_use_304(self):
        self.run_sync()
        self.feed.code = 304
        self.now += timedelta(days=1)
        with self.assertRaisesRegex(ValueError, "unexpected 304"):
            self.run_sync()
        self.assertIsNone(self.feed.requests[-1].get_header("If-none-match"))
        for raw in ('broken JSON', '[]', '{"URL": 1, "ETag": "x", "Body": ""}',
                    '{"URL": "x", "ETag": "x", "Body": "invalid IP"}'):
            with self.subTest(raw=raw):
                self.cache_path.write_text(raw)
                with self.assertRaisesRegex(ValueError, "unexpected 304"):
                    self.run_sync()
        self.assertEqual(self.calls(), ["called"])

    def test_existing_cache_format_and_atomic_replacement(self):
        self.run_sync()
        raw = json.loads(self.cache_path.read_text())
        self.assertEqual(set(raw), {"URL", "ETag", "Body"})
        self.assertEqual(self.cache_path.stat().st_mode & 0o777, 0o600)
        with patch.object(connector.os, "replace", side_effect=OSError("disk error")):
            with self.assertRaises(OSError):
                self.run_sync()
        self.assertEqual(json.loads(self.cache_path.read_text()), raw)
        self.assertEqual(list(self.state.glob(".feed-*")), [])

    def test_concurrent_execution_is_rejected_before_fetching(self):
        with (self.state / "sync.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError, "another synchronization"):
                self.run_sync()
        self.assertEqual(self.feed.requests, [])
        self.assertEqual(self.calls(), [])

    def test_cli_reports_configuration_error(self):
        path = self.state / "invalid.yaml"
        path.write_text("lookback_days: 0")
        result = subprocess.run([sys.executable, connector.__file__, "--config", str(path), "--dry-run"],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("lookback_days", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
