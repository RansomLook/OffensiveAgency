# offensive.agency

Tracker of offensive AI agents exposed on the Internet: web consoles and APIs of
autonomous penetration testing frameworks that answer on public IPs.

**Data by [ONYPHE](https://www.onyphe.io/).** The records come from ONYPHE
`category:ctiscan` (IPs) and `category:ctiurl` (domain names) data. Special thanks to the ONYPHE team, partner of this tracker.
Other search engines can be plugged in next to it (see [External sources](#external-sources)); what they bring is marked as such
and never presented as ONYPHE data.

## Features

- Latest active hosts, with agent, port, hoster, country, first and last seen
- One page per agent: population, daily curve, countries, hosters, ports, and the exact ONYPHE queries used
- One page per IP with co-hosting: every other service seen on the same IP, C2 frameworks included
- Domains serving an agent, including instances hidden behind a CDN (from ctiurl)
- Network type of every IP (hosting, cloud provider, CDN front) with a warning for analysts who only see the IP in their logs
- Clusters of hosts sharing a deployment detail (for example a modified build)
- Every IP and domain checked against the MISP warning lists (cloud and CDN ranges, scanners, resolvers, top domains), as information
- Confirmed false positives kept on their page and marked, but left out of every list, feed and counter
- Relationship graph: agents, IPs, domains, ASNs, certificates and co-hosted C2 linked by typed, dated and sourced relations, explorable from any agent, host or cluster page
- Agents that expose nothing are described too: a catalogue of tools reviewed from their source code, with how to recognise them in your own logs
- Vulnerability research agents, which find and prove flaws in software their operator holds instead of attacking networks, are marked as such, with what to do about them
- For each agent: its forks, continuations and derivatives, and the dates its fingerprints were widened
- Statistics page and world map of the hosting countries, day by day, precomputed
- Public API (`/api/v1`, described in OpenAPI) with filters, bulk lookup of your own IPs and networks, and what changed since a day
- Feeds: IP and domain lists, CSV, NDJSON, STIX 2.1, MISP, Atom, Suricata
- [CrowdSec integration](integration/crowdsec/): Python 3.13 connector that bans confirmed, non-CDN IPs observed 60 days ago or more recently, refreshed every three hours, with an online installer for an existing CrowdSec installation
- Detection rules for the agents (Suricata, Sigma, YARA) in `rules/`
- Optional announcement of the new IPs on Mastodon
- 100 % passive: the tracker reads search engine data and never connects to a listed host

## How a host is classified

Fingerprints live in `agentlook/signatures/sigs.yaml`. Each one belongs to a family
(page, favicon, certificate...). Two independent families on one IP make it
**confirmed**, one makes it **probable**. The ONYPHE "Offensive Agent" device class
confirms on its own. IPs tagged as honeypots, or answering on 150 ports or more, are dropped.

### MISP warning lists

Every collection tags the tracked IPs and host names that appear in the
[MISP warning lists](https://github.com/MISP/misp-warninglists) (CC0): cloud and CDN ranges,
public resolvers, research scanners, top domain lists. The tag is information, not a verdict: most
agents run in those clouds, so nothing is hidden. The record of a host or a name lists the warning
lists it is in (`warninglists` in the API, a line on the host page), and the MISP feed clears `to_ids`
on it, as MISP does on import. A host proven harmless goes in `false_positives.yaml` by hand.

The lists are not in this repository. `poetry run update-warninglists` clones them into
`warninglists_dir` (`data/misp-warninglists` by default) on the first run, pulls them afterwards, then
tags the whole history; `--no-pull` tags again with the copy on disk. Leave lists out with
`warninglists_exclude` in `config/generic.json`, by directory name (`tranco`, `datacenter-ipv4`...).
Matching follows MISP for the attribute types of the MISP feed (`ip-dst`, `domain`, `hostname`): a
`hostname` list also covers the subdomains of each entry.

### Confirmed false positives

An IP or a host name that matched but does not run an agent, as its owner or a check of the host
confirmed, goes in `agentlook/signatures/false_positives.yaml`:

```yaml
false_positives:
  - ip: 198.51.100.7
    confirmed: "2026-12-24"
    reason: Confirmed false positive (owner confirmation).
  - domain: www.example.org
    confirmed: "2026-12-24"
    reason: Confirmed false positive (owner confirmation).
```

The tag is applied when the store is read, never written into it. The IP or the name keeps its page
and its record in the API (`false_positive`, `active` false), with the reason; it leaves every list,
feed and counter, the clusters and the relationship graph, and is never announced on Mastodon.
`/api/v1/lookup` returns it under `false_positives` instead of `matches`. Removing the entry brings it
back with its whole history. After an edit, run `poetry run collect --refresh-stats`, then restart the
website. The reason is public: do not name the owner without their consent.

# Install guide

```bash
poetry install
cp config/generic.json.sample config/generic.json
echo "AGENTLOOK_HOME=$(pwd)" > .env
```

Requirements: a `valkey-server` (or `redis-server`) binary, and the ONYPHE CLI configured with an API key (next section).

`poetry install` also installs the `dev` group (shapely, playwright), which only three scripts of `tools/` need.
Leave it out on a server with `poetry install --without dev`.

## ONYPHE CLI

The collector does not call the ONYPHE API itself: it runs the official `onyphe`
command-line client ([github.com/onyphe/cli](https://github.com/onyphe/cli), written in Perl)
and reads its exports. The website does not need it; only the host that runs
`poetry run collect` does.

1. Install the Perl modules the client needs (Debian / Ubuntu):

```bash
sudo apt-get install git perl cpanminus libmodule-build-perl libmojolicious-perl libtie-ixhash-perl \
    liblwp-protocol-https-perl libjson-xs-perl libfile-slurp-perl libregexp-ipv6-perl \
    libtext-csv-xs-perl libnet-ip-perl
sudo cpanm -n Config::INI::Tiny Text::ParseWords Net::IPv4Addr Regexp::IPv4 Compress::Raw::Zlib
```

On another system, install all of them from CPAN:
`Module::Build Mojolicious Config::INI::Tiny Tie::IxHash LWP::Protocol::https JSON::XS
Text::ParseWords File::Slurp Net::IPv4Addr Regexp::IPv4 Regexp::IPv6 Text::CSV_XS Net::IP
Compress::Raw::Zlib`.

2. Build and install the client:

```bash
git clone --depth 1 https://github.com/onyphe/cli.git onyphe-cli
cd onyphe-cli
perl Build.PL && ./Build && ./Build test
sudo ./Build install            # installs /usr/local/bin/onyphe
onyphe -version
```

3. Give it your API key, in `~/.onyphe.ini` of the user that runs the collector:

```ini
api_endpoint = https://www.onyphe.io/api/v2
api_key = <your ONYPHE API key>
```

```bash
chmod 600 ~/.onyphe.ini
```

The key stays in that file. It is never written in `config/generic.json` nor in this repository.

4. Check that the key can read the two categories the tracker uses:

```bash
onyphe -count -search 'category:ctiscan app.device:"offensive agent" -since:30d'
onyphe -count -search 'category:ctiurl app.device:"offensive agent" -since:30d'
```

Each command must print a number. If the API answers `time range ... not allowed, maximum authorized is: 30d`,
your licence caps the window: keep `"onyphe_window": "-since:30d"` (or less) in `config/generic.json`. The collector prefers the Export API (`onyphe -export`). When the licence does not include it
(`API access denied`), it switches by itself to the Search API: one page of 10 000 results per
query, and one query per day for the few fingerprints that exceed that ceiling.

If the client is not on the `PATH` of the cron user, set its full path in
`onyphe_bin` (`config/generic.json`).

# Usage

```bash
poetry run start        # valkey cache, then the website under gunicorn
poetry run collect      # one collection: fetch, classify, store, rebuild statistics
poetry run collect --external   # same, and also query the external sources (once a day is enough)
poetry run collect --no-post    # same as a full run, without the Mastodon announcement
poetry run collect --refresh-stats    # rebuild the statistics only, after editing false_positives.yaml
poetry run collect --seed-graph       # build the relationship graph from the stored records
poetry run update-warninglists        # clone or pull the MISP warning lists, then tag the stored hosts
poetry run update-warninglists --no-pull   # tag again with the copy on disk
poetry run stop
```

Replay or seed from an existing raw directory, without querying ONYPHE:

```bash
poetry run collect --raw data/raw/2026-11-21 --no-fetch
```

## Adding an agent

Everything is in `agentlook/signatures/sigs.yaml`. Add one block under `tools:`; the key is the
slug used in URLs and in the API.

```yaml
  myagent:
    name: MyAgent
    summary: One sentence shown at the top of the agent page.
    repo: https://github.com/author/myagent
    default_port: 8080
    indicators:
      - {family: title,   name: title, query: 'html.title.text:"MyAgent"'}
      - {family: favicon, name: fav,   query: 'favicon.data.md5:<md5>'}
      - {family: cert,    name: cert,  query: 'cert.subject.cn:"myagent.local"'}
```

- `family` groups indicators that are not independent (two page titles are one family).
  Two families on one IP make it confirmed, one makes it probable.
- `strong: [family]` confirms on its own; `weak: [family]` is dropped when alone.
- A loose query needs a guard on the indicator: `title_in`, `title_re` or `port`.
- `ctiurl: false` keeps an indicator out of ctiurl, where it would match pages that only mention the tool.
- `onyphe_product` is the `component.product` value when ONYPHE already classes the tool as "Offensive Agent".
- `vendor_domains: [example.org]` keeps the vendor's own sites out of the list.

Check each query first (`onyphe -count -search 'category:ctiscan <query> -since:30d'`), then run
`poetry run collect` and restart the website: the YAML files are read once at start.
A dedicated colour is optional, in `TOOL_COLORS` of `website/web/charts.py`; without it the agent is grey.

### Describing an agent

Optional keys of the same block, shown on the agent page and under `profile` in `/api/v1/agents/<slug>`.
A missing key shows nothing.

```yaml
    details: >
      What the tool does, how it is built, how autonomous it is.

      A blank line starts a new paragraph.
    language: Go
    license: MIT
    first_release: "2026-03"
    capabilities: [reconnaissance, exploitation, reporting]
    traces:                       # how a defender spots it in their own logs
      user_agents: ["myagent/1.0"]
      paths: ["/api/v1/health"]
      headers: ["X-MyAgent: 1"]
    references:
      - {title: "Write-up", url: "https://example.org/analysis"}
    repo_note: "What happened to the original repository, when it disappeared or moved."
    related:                      # other repositories of the same tool, see "Forks and continuations"
      - {name: author/fork, url: "https://github.com/author/fork", kind: continuation, note: "maintained line"}
    coverage:                     # what the fingerprints started to match, and when
      - {date: "2026-11-27", note: "Added the stylesheets of the published builds."}
```

A `coverage` note is shown on the agent page and, for seven days, on its card of the Agents page: when a fingerprint is
added, hosts that were already online enter the list as new, and the note says so.

`traces` accepts any key (`user_agents`, `markers`, `paths`, `headers`, `dns`, `ports`, `behaviour`, `other`, `host`, `outbound` have a label), each
with a list of values. No collection is needed after such a change, only a restart of the website.

### Agents that are not seen online

`agentlook/signatures/catalog.yaml` lists agents that were reviewed but expose nothing a passive scan
can recognise. A block there takes `name`, `summary`, `repo`, the description keys above and
`exposure` (one sentence: why the agent is not tracked). It has no `indicators`. These agents get a
page and appear under "Reviewed, not seen online" and in `/api/v1/agents` with `tracked: false`.
To start tracking one, move its block under `tools:` in `sigs.yaml` and give it indicators.

### Category

A block in `sigs.yaml` or `catalog.yaml` may set `category: vulnerability-research` for an agent that finds and
proves flaws in software its operator holds (source code, or a product installed in a lab) instead of working
against running systems. Without the key, an agent is in the `attack` category. A vulnerability research agent
gets a badge and a "What to do" block on its page, where its traces move under "Traces it can leave". Reviewed
ones are listed in their own "Vulnerability research" section of the Agents page; tracked ones stay with the
tracked agents. `/api/v1/agents` gives the `category` of every agent and filters on it (`?category=`).

## Adding a cluster

In `agentlook/signatures/clusters.yaml`:

```yaml
  my-cluster:
    name: My Cluster
    tool: artex                   # agent shown on the cluster page
    repo: https://github.com/...  # optional
    first_seen: "2026-11-23"
    summary: >
      What links these hosts and why that detail is reliable.
    match:
      - {title_contains: "Text of the page title"}
      - {cert_cn: "example.com"}
```

Four rules exist: `title_contains` (case insensitive), `cert_cn` (exact), `favicon_md5` (exact) and `family`
(the host matched this fingerprint family of the cluster's agent). One matching rule is enough. Rules are tested on every service of the IPs already tracked, so an IP that no indicator
detects never joins a cluster. Recompute without querying ONYPHE with
`poetry run collect --raw data/raw/<day> --no-fetch`, then restart the website.

### A rebranded build inside a cluster

A re-skin often changes the title and the favicon, so the original indicators miss it. Add its own
indicators to the block of the original agent in `sigs.yaml` (see `fav_antifox` and `desc_antifox`
under `artex`), then its `match` rule in the cluster. Hosts of any agent join a cluster when a rule
matches; the `tool` key only says which agent the cluster page names.

## Cron setup

```
15 4 * * *  cd /opt/offensive.agency && poetry run update-warninglists >> logs/warninglists.log 2>&1
30 4 * * *  cd /opt/offensive.agency && poetry run collect --external >> logs/collect.log 2>&1
```

`update-warninglists` pulls the MISP warning lists from GitHub; the collection tags with the copy on disk.

`--external` does nothing when no external source is configured. New IPs are announced on Mastodon when `mastodon_url`
and `mastodon_token` are set in `config/generic.json`; `--no-post` skips the announcement for one run.

Run it daily. ctiscan keeps about one month, so the history of this tracker
exists only in its own Valkey store.

## Storage

Valkey over a unix socket (`cache/`), append-only file enabled.

| DB | Name | Content |
|---|---|---|
| 0 | CONFIG | meta of the last collection and of the last tagging with the MISP warning lists, IPs already announced on Mastodon (`notified`) |
| 1 | TASKS | `running`, `shutdown` |
| 2 | HOSTS | one hash per IP (with its MISP warning lists), one per domain, indexes per agent, relations of the graph (`rel:<TYPE>`) |
| 3 | SERVICES | co-hosting, services per IP |
| 4 | CLUSTERS | cluster members |
| 5 | STATS | per-day sets, precomputed summary |

Back up `cache/appendonlydir/` and `cache/dump.rdb`: they hold the only copy of the history.
False positives are not stored: they are applied when the store is read (see [Confirmed false positives](#confirmed-false-positives)).

## Site files for robots and reporters

- `/robots.txt` points to `/sitemap.xml`, which lists the sections, one page per agent and one per cluster (host pages are left out).
- `/.well-known/security.txt` (RFC 9116) is served only when `security_contact` is set in `config/generic.json`
  to a `mailto:` or `https:` address; its expiry date is always 180 days ahead. Empty = 404.
- Host lists are kept in memory by each worker until the data stamp changes: the time of the last collection, then the time of
  the last tagging with the MISP warning lists (the stamp is read every 60 seconds). An edit of `false_positives.yaml` needs a restart.

## Web API

The API is under `/api/v1`. The page `/api` documents every endpoint with its parameters and an example, and
`/api/v1/openapi.json` gives the same as OpenAPI 3.1. Answers are JSON, with `data`, `meta` and `links`.

| Group | Endpoints |
|---|---|
| Hosts | `/hosts`, `/hosts/<ip>`, `/facets`, `/lookup` (send your IPs, networks and domains, get back the ones the tracker knows) |
| Domains | `/domains`, `/domains/<name>` |
| Agents and clusters | `/agents`, `/agents/<slug>`, `/clusters`, `/clusters/<slug>`, `/c2` |
| Statistics | `/stats`, `/timeline`, `/days/<day>`, `/map`, `/changes` (what appeared and what left since a day) |
| Feeds | `/feeds/ips.txt`, `/feeds/domains.txt`, `/feeds/hosts.csv`, `/feeds/hosts.ndjson`, `/feeds/stix.json`, `/feeds/misp.json`, `/feeds/new.atom`, `/feeds/suricata.rules` |
| Graph | `/graph` and the endpoints of the next section |
| Meta | `/`, `/status`, `/openapi.json` |

Host and domain records carry `warninglists`, the MISP warning lists that hold the address or the name (information only).
A confirmed false positive is in no list; its own record has `false_positive` and `active` false, and `/lookup` returns it
under `false_positives` instead of `matches`.

The earlier paths still answer: `/api/ips.txt`, `/api/domains.txt`, `/api/hosts.csv`, `/api/hosts.json`, `/api/host/<ip>`, `/api/stats.json`.

## Relationship graph

Page `/graph`, API under `/api/v1/graph` (documented on `/api`). The model is in `agentlook/graph.py`:

- **Entities** have a stable identifier `type:value`: `agent:artex`, `ip:203.0.113.7`, `domain:example.org`, `asn:AS64500`,
  `hoster:<name>`, `cert:<md5 fingerprint>`, `port:8787`, `service:<C2 framework>`, `cluster:<slug>`.
- **Relations** are typed (`OBSERVED_ON_IP`, `SERVED_ON_IP`, `IN_ASN`, `OPERATED_BY`, `PRESENTS_CERT`, `EXPOSES_PORT`, `COHOSTS_C2`,
  `IN_CLUSTER`, `VARIANT_OF`). Each one keeps its first and last day, its sources, a qualification (confirmed, probable,
  correlation, unknown) and its evidence. Every type documents what it means and what it does not prove.
- **History**: every collection merges its relations into `rel:<TYPE>`. A relation is never deleted; when it stops being
  observed its last day stops moving. The days an agent was seen on an IP come from the per-day sets.
- **Groupings** (`/api/v1/graph/clusters`): curated clusters, same certificate fingerprint, same set of agents on an address,
  names and addresses linked together, same ASN. Each states its rule; none is an attribution.

The graph is filled by `poetry run collect`. On a store that predates it, build it once from the stored records:

```bash
poetry run collect --seed-graph
```

Certificate fingerprints are kept from the first collection that runs with this version: certificate relations do not exist
for earlier days. The website reads the whole graph once per collection and keeps it in memory in each worker.

`/graph` is drawn with [Pivotick](https://github.com/Pivotick/Pivotick) (MIT), vendored as published in
`website/web/static/vendor/pivotick/` with its version, checksums and upgrade notes. `static/js/graph-pivotick.js` is the
glue: styles per entity type and per qualification, the side panels (properties, what a link does not prove, evidence
fetched on demand) and the pivot "Observed relations", which asks for exact counts first, refuses above 200 results,
and stages what it fetches for the analyst to choose. The library runs under the site's Content-Security-Policy as it is.

`/graph/classic` keeps the earlier home-made view (`static/js/graph.js`) for what the library does not provide: the
path search and the comparison of two dates. It has three modes, kept in the URL: **Graph** (a bounded cut, grown on demand by batches of related entities),
**Path** (chains of observed relations between two entities) and **Compare** (the same cut at two dates). Clicking a link
opens the full record of the relation: explanation, method, limits, the facts behind its strength and one observation per day.
Views are saved in the browser and exchanged as files: the site has no accounts, so nothing is stored on the server.

| Endpoint | Content |
|---|---|
| `/api/v1/graph` | bounded cut around `center`; `meta.complete`, `meta.counts`, and `available` / `shown` / `hidden` on every node |
| `/api/v1/graph/relationships/<id>` | one relation: explanation, method, caveat, factors, observations |
| `/api/v1/graph/entities/<id>/neighbors` | one batch of related entities (`batch`, `cursor`), with the exact total and what remains |
| `/api/v1/graph/paths` | paths between `start` and `end`, bounded by `max_hops`, `max_paths` and a time budget |
| `/api/v1/graph/diff` | relations and entities at `at_a` and `at_b`: `both`, `appeared`, `not_observed` |
| `/api/v1/graph/export` | JSON, CSV or GraphML, each stating its schema version, parameters and complete or partial status |

Design decisions, limits and the acceptance checklist are in [GRAPH.md](GRAPH.md).

Tests (no server, no ONYPHE query):

```bash
AGENTLOOK_HOME=$(pwd) python3 tools/graph_test.py data/raw/<day>   # a real raw directory
AGENTLOOK_HOME=$(pwd) python3 tools/graph_v2_test.py               # a controlled data set built by the test
python3 tools/graph_pivotick_e2e.py http://127.0.0.1:5000          # browser test of /graph on a running instance (needs Playwright)
python3 tools/graph_e2e.py http://127.0.0.1:5000                   # same for /graph/classic
```

## Forks and continuations

Each agent page lists the other repositories of the tool, under "Forks and continuations":

- `repo` in `sigs.yaml` stays the original repository, even after it disappears; `repo_note` says what happened to it.
- `related` in `sigs.yaml` is written by hand: continuations, derivatives and archives, with a kind and a short note.
- `agentlook/signatures/forks.yaml` is generated: `poetry run python tools/update_forks.py` reads, for each tracked agent, the hundred most starred forks from the public GitHub API (one request per agent, 60 an hour without `GITHUB_TOKEN`). The page shows the forks pushed on a later day than they were made, or with five stars or more, and counts the others.

A fork is a copy of the source: the page says so, and it never links a fork to a host.

## External sources

ONYPHE is the reference source. Other search engines can be added next to it, as many as you
have accounts for: one module per engine in `agentlook/externals/`, with its queries in a YAML
file of the same name. None is shipped with the project, because an account, its quota and
the query syntax of an engine belong to whoever runs the instance.

To add one:

1. copy `agentlook/externals/sample.py.sample` to `agentlook/externals/<name>.py` and fill in
   `search()` (and `quota_left()` if the engine has a quota);
2. copy `sample.yaml.sample` to `<name>.yaml` and write one query per agent and per family, in
   the syntax of that engine;
3. give the account in `config/generic.json`:
   `"externals": {"<name>": {"key": "...", "endpoint": "https://...", "min_quota": 10000}}`;
4. run `poetry run collect --external`.

Your copies are ignored by git. Every external source is queried one day at a time, only for the
days no earlier run fetched, and a source that fails does not stop the others. On the site and
in the API they all appear as "external source": a clue counts once per family, whichever
engine saw it, and a host seen by an external source alone is never announced as coming from ONYPHE.

## Detection rules

`rules/` holds Suricata, Sigma and YARA rules for the tracked and reviewed agents, with what
they are worth and how they were tested: see `rules/README.md`.
The site reads them from there, once per worker (`website/web/rules.py`): `/rules` lists them by agent, each agent page
shows its own, `/rules/<file>` serves a file and `/rules/offensive-agency-rules.zip` all of them. A rule is filed under the
agent whose page it names (`reference` of Suricata and YARA, `references` of Sigma); restart the site after changing them.

## Tests

No server and no query to a search engine is needed:

```bash
export AGENTLOOK_HOME=$(pwd)
poetry run python tools/offline_test.py data/raw/<day>    # ingestion, classification and every page of the site
poetry run python tools/api_test.py data/raw/<day>        # every endpoint of the API, false positives and warning lists included
poetry run python tools/graph_test.py data/raw/<day>      # the graph, on a real raw directory
poetry run python tools/graph_v2_test.py                  # the graph, on a data set built by the test
```

The two browser tests of the graph need a running instance and Playwright, see [Relationship graph](#relationship-graph).

## Contributing

Source: [github.com/RansomLook/OffensiveAgency](https://github.com/RansomLook/OffensiveAgency). False positives,
fingerprints, new agents and detection rules are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Credits

- **[ONYPHE](https://www.onyphe.io/)** provides the data and is the partner of this tracker.
- **[Athar](https://github.com/Athar-HQ/Athar)**, a rule set by Florian Roth, Gameel Ali (@MalGamy12) and Marco Pedrinazzi (@pedrinazziM):
  part of the fingerprints of ARTEX, CyberStrikeAI, PentAGI and Cairn, and the tracking of PentestCode and DeepAudit, come
  from it. They are used under the [Detection Rule License 1.1](https://github.com/Athar-HQ/Athar/blob/main/LICENSE.Detection.Rules.md)
  and marked in `agentlook/signatures/sigs.yaml` where they stand, with the author of each rule. Each one was counted in
  ONYPHE before it was added.
- **[Pivotick](https://github.com/Pivotick/Pivotick)** (MIT) draws the graph.

# License

Code: AGPL-3.0-or-later, see `LICENSE`. Data and detection rules: CC BY 4.0. Fingerprints taken from Athar keep the
Detection Rule License 1.1.
