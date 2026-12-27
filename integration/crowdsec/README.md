# Offensive Agency → CrowdSec

Linux connector for an **existing CrowdSec installation**, with a working LAPI
and bouncer. It imports the confirmed IP feed every three hours through
`cscli decisions import`. No changes to the CrowdSec engine are required.

The feed uses `scope=all`, `level=confirmed`, `include_cdn=0`, and
`last_seen_from=today UTC − 60 days`. The window is **60 days**, rather than two
calendar months. Decisions last four hours and carry the reason
`offensive-agency`. Addresses leaving the feed expire within four hours of their
last successful import. Other decisions are never deleted by this connector.

An exposed offensive agent console does not establish malicious activity.
Review the feed before enabling bans. Shared CDN addresses are excluded by the
API. This connector rejects malformed addresses, private addresses, loopbacks,
link-local addresses, multicast and networks. CrowdSec's LAPI allowlists are
handled by `cscli`; log parser whitelists do not protect manual imports.

## Online installation

Requirements: Linux, systemd, CrowdSec with `cscli decisions import` supporting
`--format values` and `--batch`, plus `curl`, `tar` and `sha256sum`.
The installer downloads only this integration's files, never the full repository.
It builds a static binary with Go; when Go is absent, a temporary, checksum-checked
official compiler is downloaded on amd64 and arm64. Other architectures need
Go 1.23+ already installed. No compiler remains installed by the bootstrap.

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

This directory is an independent Go module to keep the online download small.
It does not change the tracker's Python dependencies. From this directory:

```bash
go test -count=1 -cover ./...
go vet ./...
bash -n install.sh test-install.sh
bash test-install.sh
```

The installer test downloads fixtures through a local `curl` substitute, builds
the actual binary, checks staged installation and preservation of configuration,
and validates the systemd units. It never writes to the host's `/etc` or starts
a timer. `bash install.sh --destdir /absolute/staging/path` also stages an online
installation without root or a running CrowdSec.

Also verify the connector against a running CrowdSec instance before deployment.

Sources: [Offensive Agency API](https://www.offensive.agency/api),
[CrowdSec decisions import](https://docs.crowdsec.net/docs/cscli/cscli_decisions_import/).
