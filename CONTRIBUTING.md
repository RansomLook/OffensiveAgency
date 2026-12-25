# Contributing

Thank you for helping. This tracker lists hosts that expose an offensive AI agent, and describes
the agents so that defenders can recognise them. A wrong entry accuses someone, so every change is
checked against data before it is merged.

The house rules:

- **Passive only.** Nothing in this project connects to a listed host, and no contribution may add
  code that does. Evidence comes from search engines and from the published source of the tools.
- **Defensive only.** Fingerprints, detection rules and descriptions are welcome. Exploit code,
  payloads and working jailbreak prompts are not.
- **A relation is an observation.** Do not write that two hosts share an operator because they share
  a certificate, an address or a network.

## Report a false positive

Open an issue with the [False positive form](https://github.com/RansomLook/OffensiveAgency/issues/new?template=false_positive.yml):
the IP or the domain, the agent it is listed under, and what the host really is.
If you operate the host and do not want to say so publicly, write to the contact in
[`/.well-known/security.txt`](https://www.offensive.agency/.well-known/security.txt).

We check the fingerprints that matched, and either tighten them or explain why the host stays.
A confirmed false positive is listed in `agentlook/signatures/false_positives.yaml`: its page stays,
marked as such, and it leaves the lists, feeds and counters (see "Confirmed false positives" in the README).

## Propose a fingerprint

Fingerprints live in `agentlook/signatures/sigs.yaml` (see "Adding an agent" in the README). In the
pull request, give for each indicator:

1. where it comes from: a file and a line of the tool's source, or a rule set with its licence;
2. how many documents it matches over 30 days
   (`onyphe -count -search 'category:ctiscan <query> -since:30d'`), and how many of them are tagged
   as honeypots;
3. its family. Two indicators read from the same page are one family: they do not confirm each other.

A query that matches a common word needs a guard (`title_in`, `title_re`, `port`). A family that is
too common on its own goes in `weak`.

If you have no ONYPHE account, say so: we run the counts.

## Propose an agent

An agent that exposes a page, an icon or a certificate of its own goes in `sigs.yaml`. An agent that
exposes nothing goes in `agentlook/signatures/catalog.yaml`, with one sentence in `exposure` that
says why it cannot be tracked.

In both cases describe what you read in the source: what the tool does, what reaches a target, and
the traces a defender can look for (`traces`). Leave out what you did not verify, and say "according
to its author" for what only the documentation claims.

Forks, continuations and derivatives of an agent that is already listed go in its `related` list.

## Propose a detection rule

Rules are in `rules/` (Suricata, Sigma, YARA), in English. Say what the rule was tested on. A rule
that was only checked for syntax is accepted, as long as its description says so. Use a private
`sid` and tell us; we assign the final number.

## Add an external source

See "External sources" in the README. Modules for a search engine stay on your side: accounts,
quotas and query syntax are not part of this repository, and pull requests that add one are declined.
A fix to `sample.py.sample` or to the driver (`agentlook/external.py`) is welcome.

## Code

```bash
poetry install
export AGENTLOOK_HOME=$(pwd)
poetry run python tools/offline_test.py data/raw/<day>
poetry run python tools/api_test.py data/raw/<day>
poetry run python tools/graph_v2_test.py
```

The tests need a raw directory produced by a collection. Without an ONYPHE account you can still run
`graph_v2_test.py`, which builds its own data.

The site has no JavaScript build chain and a strict Content-Security-Policy: no inline script, no
external resource. Text is plain English, short sentences, no jargon when a common word exists.

## Licence

Code is AGPL-3.0-or-later; data and detection rules are CC BY 4.0. By contributing you agree that
your contribution is published under the same terms. Keep the credit and the licence of anything you
take from another rule set.
