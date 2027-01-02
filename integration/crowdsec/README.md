# Offensive Agency → CrowdSec

Linux connector for an **existing CrowdSec installation**, with a working LAPI
and bouncer. It imports the confirmed IP feed every three hours through
`cscli decisions import`. No changes to the CrowdSec engine are required.

## Which IPs are banned?

**An IP observed by Offensive Agency 60 days ago or more recently is selected
for a ban**, provided its detection is confirmed and it is not a shared CDN IP.
The 60-day boundary is included. This is a rolling window of observations,
controlled by `lookback_days`.

| Most recent observation | Selected for a ban? |
| --- | --- |
| Today | Yes |
| 30 days ago | Yes |
| 60 days ago | Yes: the cutoff date is included |
| 61 days ago, with no newer observation | No |

This uses the **most recent observation**, not the IP's first appearance. An IP
first seen six months ago and seen again yesterday is selected. Each new
observation moves its most recent observation forward.

The API request uses `scope=all` to search the whole history, `level=confirmed`
for confirmed detections, `include_cdn=0` to exclude shared CDN addresses, and
`last_seen_from=today UTC − 60 days` for the inclusive cutoff. The API works with
UTC calendar dates, not timestamps: the whole cutoff day is included.

## How long does the ban last?

The **60 days select the IPs**. Each CrowdSec decision lasts **four hours** and
uses the reason `offensive-agency`. Every three hours, the connector imports the
current selection again, renewing those decisions. With successful scheduled
runs, a selected IP stays banned throughout the observation window.

Once an IP falls outside the window or disappears from the filtered feed, its
ban is no longer renewed. Its last imported ban expires at most four hours
after that import. For example, an IP last seen 61 days ago is no longer selected,
but its previous ban can remain active until it expires. The connector never
deletes other CrowdSec decisions.

An exposed offensive agent console does not establish malicious activity.
Review the feed before enabling bans. Shared CDN addresses are excluded by the
API. This connector rejects malformed addresses, private addresses, loopbacks,
link-local addresses, multicast and networks. CrowdSec's LAPI allowlists are
handled by `cscli`; log parser whitelists do not protect manual imports.

## Online installation

Requirements: Linux, systemd, **Python 3.13+ with venv and pip**, `curl`, and an
existing CrowdSec with `cscli decisions import` supporting `--format values`
and `--batch`. Python must already be installed; use `PYTHON=/path/to/python3.13`
to select a nonstandard interpreter. Distribution packages may provide venv
separately, for example `python3.13-venv`.

The installer downloads only this integration's files, never the full repository.
It installs the Python script and PyYAML into a dedicated environment under
`/opt/crowdsec-offensive-agency` and a launcher at
`/usr/local/bin/crowdsec-offensive-agency`. PyYAML is installed from a wheel;
no compiler is needed. The tracker's Python environment is left untouched.

**Once this PR is merged**, installation from upstream is:

```bash
curl -fsSL https://raw.githubusercontent.com/RansomLook/OffensiveAgency/main/integration/crowdsec/install.sh | sudo bash
```

For a fork or a PR, replace `OWNER` and `COMMIT_SHA` in both the URL and the
installer environment. Prefer a reviewed full commit SHA for reproducibility:

```bash
curl -fsSL https://raw.githubusercontent.com/OWNER/OffensiveAgency/COMMIT_SHA/integration/crowdsec/install.sh \
  | sudo env CROWDSEC_REPOSITORY=OWNER/OffensiveAgency CROWDSEC_REF=COMMIT_SHA bash -s -- --no-start
```

`--no-start` installs without enabling the timer. Existing configuration is
preserved when reinstalling. `CROWDSEC_CONFIG=/path/to/config.yaml` selects a
nonstandard CrowdSec configuration on first installation. The installed connector
does not need API credentials of its own: `cscli` uses the existing credentials.
The configuration keys and feed cache are compatible with the earlier connector.

Review `/etc/crowdsec-offensive-agency/config.yaml`, then validate and enable:

```bash
sudo crowdsec-offensive-agency --dry-run
sudo systemctl enable --now crowdsec-offensive-agency.timer
sudo journalctl -u crowdsec-offensive-agency.service
sudo cscli decisions list --origin cscli-import --scenario offensive-agency
```

The timer first runs ten seconds after activation, then at 00:00, 03:00, … UTC.
If the server was offline, systemd catches up once. Inspect the next execution
with `systemctl list-timers crowdsec-offensive-agency.timer`.

## Verify synchronization and bans

Run the following commands **as root**, from any directory, including `/root`.
They use the default paths and the default reason `offensive-agency`; adjust
these if you changed the configuration. The Python commands use the installed
venv and do not require `jq` or manual venv activation.

### Check the installed environment and configuration

```bash
/opt/crowdsec-offensive-agency/venv/bin/python --version
/opt/crowdsec-offensive-agency/venv/bin/python -m pip show PyYAML
cat /etc/crowdsec-offensive-agency/config.yaml
systemctl cat crowdsec-offensive-agency.service crowdsec-offensive-agency.timer
```

Python should be 3.13 or newer. The configuration should contain
`lookback_days: 60`, `duration: 4h` and the correct `cscli` and CrowdSec
configuration paths. `systemctl cat` shows the installed units and any overrides.

### Check automatic scheduling and the last result

```bash
systemctl is-enabled crowdsec-offensive-agency.timer
systemctl is-active crowdsec-offensive-agency.timer
systemctl list-timers --all crowdsec-offensive-agency.timer
systemctl show crowdsec-offensive-agency.timer \
  -p LastTriggerUSec -p NextElapseUSecRealtime
systemctl show crowdsec-offensive-agency.service \
  -p Result -p ExecMainStatus -p ExecMainStartTimestamp -p ExecMainExitTimestamp
```

The timer should be `enabled` and `active`, with a next execution displayed.
After a completed successful run, the service should report `Result=success`
and `ExecMainStatus=0`. Before the first execution, empty timestamps or an initial
zero status do not prove an import occurred. Check the timestamps and journal.

The service is a oneshot: **`inactive (dead)` between executions is normal**.
The timer stays active. Calendar executions are configured at 00:00, 03:00, …
UTC; displayed times can use the server's local timezone. A manual import does
not move that calendar schedule.

### Read the import history and errors

```bash
journalctl -u crowdsec-offensive-agency.service --since "24 hours ago" --no-pager
systemctl status crowdsec-offensive-agency.service --no-pager
```

To watch the next execution live, use the following command and press `Ctrl+C`
to stop watching:

```bash
journalctl -u crowdsec-offensive-agency.service -f
```

Look for `validated ... dry_run=False`, the `cscli` import output, and a
successful service result. **The `validated` message alone is not proof of a
successful import**: validation happens before `cscli` runs. `dry_run=True`
validates the feed without importing or renewing any bans.

### Validate the feed or request an import now

Validate without changing decisions:

```bash
crowdsec-offensive-agency --dry-run
```

The following command performs a **real import and renews bans**, recording the
result in the service journal:

```bash
systemctl start crowdsec-offensive-agency.service
systemctl show crowdsec-offensive-agency.service -p Result -p ExecMainStatus
journalctl -u crowdsec-offensive-agency.service -n 50 --no-pager
```

If the timer has not been enabled yet, enable it for subsequent automatic runs:

```bash
systemctl enable --now crowdsec-offensive-agency.timer
```

### Check the last successful synchronization and feed freshness

After a successful run, inspect the cache using the installed configuration:

```bash
/opt/crowdsec-offensive-agency/venv/bin/python -I - <<'PY'
from datetime import UTC, datetime
from pathlib import Path
import sys

sys.path.insert(0, "/opt/crowdsec-offensive-agency")
from crowdsec_offensive_agency import load_config, parse_feed, read_cache

config = load_config(Path("/etc/crowdsec-offensive-agency/config.yaml"))
path = Path(config.state_dir) / "feed.json"
cache = read_cache(path)
if cache is None:
    raise SystemExit("No valid feed cache: inspect the service journal.")
print("Last successful synchronization (UTC):",
      datetime.fromtimestamp(path.stat().st_mtime, UTC).isoformat())
print("Feed URL:", cache.URL)
print("ETag:", cache.ETag)
print("Unique IPs in the cached feed:", len(parse_feed(cache.Body)))
PY
```

The cache modification time advances after a successful synchronization,
including an empty feed or an HTTP 304. Dry runs and failed imports do not
advance it. An HTTP 304 still causes the cached decisions to be imported again.

Check the source API's health and collection date separately:

```bash
curl -fsS https://www.offensive.agency/api/v1/status \
  | /opt/crowdsec-offensive-agency/venv/bin/python -m json.tool
```

The API publishes data daily. **An unchanged IP count or ETag between two
three-hour runs is normal**. Cache modification time shows synchronization
activity, not the age of the source observations; the API status reports the
source data date. `Feed URL` shows the requested cutoff and filters.

### List and count the active imported bans

List all active decisions from this connector, with the remaining ban duration:

```bash
cscli decisions list --origin cscli-import --scenario offensive-agency --type ban --limit 0 | less -S
```

Use the arrow keys to navigate and `q` to quit. `--limit 0` removes the list
limit. The `500` event count on a batch is **500 imported decisions**, not 500
attacks from every IP. A shared alert ID identifies the import batch.

Count unique IPs rather than rows or import batches:

```bash
cscli -o json decisions list --origin cscli-import --scenario offensive-agency --type ban --limit 0 \
  | /opt/crowdsec-offensive-agency/venv/bin/python -c '
import json, sys
ips = {
    decision["value"]
    for alert in json.load(sys.stdin) or []
    for decision in alert.get("decisions") or []
    if decision.get("origin") == "cscli-import"
    and decision.get("scenario") == "offensive-agency"
    and decision.get("type") == "ban"
    and str(decision.get("scope", "")).lower() == "ip"
}
print("Unique active imported IP bans:", len(ips))
'
```

This number can be lower than the feed count because CrowdSec allowlists can
exclude addresses. Repeated imports can temporarily overlap; the set above
counts each IP once. The count alone does not establish freshness: check the
last service result and remaining durations too.

Inspect one address, replacing the example with an IP from your list:

```bash
cscli decisions list --origin cscli-import --scenario offensive-agency --type ban --ip 38.38.190.24 --limit 0
```

For an IP that remains selected, its remaining ban duration should return close
to four hours after a successful renewal, then decrease between runs.

### Verify that the bouncer is receiving decisions

```bash
cscli bouncers list
```

Check that the expected bouncer is valid and its last API pull is recent. A
stored CrowdSec decision does not by itself prove a firewall rule was applied.
The enforcement check depends on the bouncer in use.

For the Linux firewall bouncer, inspect its service and journal (adapt the
service name if your package uses a different name):

```bash
systemctl status crowdsec-firewall-bouncer.service --no-pager
journalctl -u crowdsec-firewall-bouncer.service --since "1 hour ago" --no-pager
```

### Imported IPs versus IPs detected locally

The feed count, imported bans and batch event count do **not** show how many of
these IPs contacted your server. To inspect retained alerts associated with
CrowdSec's own decisions during the last 24 hours:

```bash
cscli alerts list --origin crowdsec --since 24h --limit 0
```

The following read-only audit counts the intersection between **currently
imported banned IPs** and **source IPs in those local CrowdSec alerts**. It also
prints the matching IPs. Temporary JSON files are deleted on exit:

```bash
(
  set -eu
  audit_dir=$(mktemp -d)
  trap 'rm -rf -- "$audit_dir"' EXIT
  cscli -o json decisions list --origin cscli-import --scenario offensive-agency --type ban --limit 0 \
    > "$audit_dir/imported.json"
  cscli -o json alerts list --origin crowdsec --since 24h --limit 0 \
    > "$audit_dir/local-alerts.json"
  /opt/crowdsec-offensive-agency/venv/bin/python - "$audit_dir/imported.json" "$audit_dir/local-alerts.json" <<'PY'
import ipaddress
import json
from pathlib import Path
import sys

def normalized(value):
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)

imported = {
    normalized(decision["value"])
    for alert in json.loads(Path(sys.argv[1]).read_text()) or []
    for decision in alert.get("decisions") or []
    if decision.get("origin") == "cscli-import"
    and decision.get("scenario") == "offensive-agency"
    and decision.get("type") == "ban"
    and str(decision.get("scope", "")).lower() == "ip"
}
observed = set()
for alert in json.loads(Path(sys.argv[2]).read_text()) or []:
    source = alert.get("source") or {}
    if str(source.get("scope", "")).lower() == "ip" and source.get("value"):
        observed.add(normalized(source["value"]))
matches = imported & observed
print("Unique active imported IP bans:", len(imported))
print("Of those, IPs in local CrowdSec alerts during the last 24h:", len(matches))
for ip in sorted(matches):
    print(ip)
PY
)
```

This is **not a count of every IP that visited the server**. It only includes
retained alerts associated with CrowdSec decisions. It misses traffic that did
not trigger such an alert, logs CrowdSec does not read, and traffic dropped by
the bouncer before it reaches application logs. An empty intersection does not
prove these IPs never contacted the server. Counting all observed connections
requires the relevant SSH, web server or firewall logs and a chosen time period.
If the LAPI collects alerts from several machines, this audit includes those
machines; inspect each alert's `machine_id` to distinguish the source hosts.

## Failures and configuration

HTTPS requests are limited to two minutes and 16 MiB. The entire feed is
validated before any import; a failed fetch never imports stale cached data.
ETag conditional requests save bandwidth. A `304` still reimports the validated
cached list to renew decisions; changing the UTC window requires a fresh list.
An empty successful feed imports nothing and lets existing decisions expire.
A failed `cscli` batch returns a nonzero exit status; earlier batches may already
have succeeded. The connector never deletes decisions to implement renewal.

The default configuration documents all settings. Ban duration must exceed the
three-hour timer interval. Concurrent executions share a lock under `state_dir`.
Dry runs validate and count IPs without calling `cscli` or updating the feed
cache; they still create the state directory and lock file. Failed runs are
reported in the journal and the next scheduled run tries again. If renewals
fail for more than four hours, decisions expire.

The systemd service permits writes only under its default state directory and
private temporary directory. If changing `state_dir`, add the corresponding
`ReadWritePaths=` via `systemctl edit crowdsec-offensive-agency.service`.

## Development

The connector targets Python 3.13 and uses its standard library plus PyYAML.
From this directory, prepare a separate environment and run the tests:

```bash
python3.13 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -r requirements.txt
.venv/bin/python -m unittest -v
bash -n install.sh test-install.sh
PYTHON=python3.13 bash test-install.sh
```

The tests cover feed validation, the UTC cutoff, renewal after an HTTP 304,
timeouts, import failures, the cache and concurrent executions. The installer
test downloads fixtures through a local `curl` substitute, creates a real Python
environment, checks the launcher and preservation of configuration, and validates
the systemd units. It never writes to the host's `/etc` or starts a timer.
`bash install.sh --destdir /absolute/staging/path` stages an online installation
without root or a running CrowdSec; the staged environment uses that absolute
path. CI runs on Python 3.13 and also stages an installation from the published
GitHub commit.

Also verify the connector against a running CrowdSec instance before deployment.

Sources: [Offensive Agency API](https://www.offensive.agency/api),
[CrowdSec decisions import](https://docs.crowdsec.net/docs/cscli/cscli_decisions_import/),
[decisions list](https://docs.crowdsec.net/docs/cscli/cscli_decisions_list/),
[alerts list](https://docs.crowdsec.net/docs/cscli/cscli_alerts_list/),
[bouncers list](https://docs.crowdsec.net/docs/cscli/cscli_bouncers_list/).
