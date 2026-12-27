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
[CrowdSec decisions import](https://docs.crowdsec.net/docs/cscli/cscli_decisions_import/).
