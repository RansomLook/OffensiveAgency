# Detection rules

Rules to spot the agents of this tracker in your own logs and on your own network. They come
with the agent descriptions: each rule points to the page of its agent on offensive.agency.

The site serves them too: https://www.offensive.agency/rules lists them by agent and gives them in one zip,
each agent page shows its own rules, `/agent/<slug>/suricata.rules` gives the Suricata rules of one agent
and `/agent/<slug>/rules.zip` all the rules of one agent (Suricata, Sigma, YARA).
https://www.offensive.agency/rules/guide tells how to load them into Suricata, a SIEM through Sigma, and YARA.

| Directory | Content |
|---|---|
| `suricata/offensive-agency.rules` | 532 Suricata rules (sid 9410001 to 9410533, private range; a rule keeps its number once published) |
| `sigma/` | 399 Sigma rules, one file per rule |
| `yara/` | 211 YARA rules in 180 files, for the files and images of the tools |

Author: RansomLook Team.

## What they are worth

- They were written from the published source of each tool, not from observed attacks. The only
  exception is the CLPZ campaign kit, whose rules come from the strings ThreatDefence reported from
  one intrusion; they are not in the public clpzcode code. Whoever
  runs a tool can change a User-Agent in one line, and several tools imitate a browser on purpose.
  A rule that stays silent proves nothing.
- The Suricata rules were replayed on synthetic traffic with Suricata 8: every rule that can be
  synthesised fires on its own flow and none fires on ordinary traffic. None was tried on real traffic.
- Rules on a TLS certificate only see TLS 1.2, where the certificate travels in clear.
- The Sigma and YARA rules were checked for syntax only.
- A rule recognises a tool, not an attacker: most of these tools are also used in authorised tests.

## Language

Messages, titles and descriptions are in English. They were translated from French: tell us
where a sentence reads wrong.

## Licence

Same as the data of the site: CC BY 4.0. These rules are our own. The fingerprints taken from the Athar
rule set are in `agentlook/signatures/sigs.yaml`, not here; their credit is in the main README.
