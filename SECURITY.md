# Security policy

## Report a vulnerability

Do not open a public issue. Use [private vulnerability reporting](https://github.com/RansomLook/OffensiveAgency/security/advisories/new)
on GitHub, or write to the contact given in
[`/.well-known/security.txt`](https://www.offensive.agency/.well-known/security.txt), in English or French.

Give what is needed to reproduce: the URL or the endpoint, the request, what you expected and what you got.
We answer as soon as we can.

## In scope

- The site and its API at `www.offensive.agency`.
- The code in this repository: the collector, the store, the website, the API and the test tools.
- A secret or personal data published by mistake in this repository or in its history.

Only the live site and the `main` branch are maintained: there is no older release to patch.

## Out of scope

- **The listed hosts.** They are not ours. To report one that attacks you, write to the abuse contact of its network;
  the host page gives the network and its AS number.
- **The agents themselves.** A flaw in an offensive tool goes to its authors; the agent page links to its repository when it has one.
- **A host listed by mistake.** This is a false positive, not a vulnerability: see
  [Report a false positive](CONTRIBUTING.md#report-a-false-positive).
- Missing security headers with no impact, rate limits on the free API, and reports from automated scanners
  with no working proof.

## Testing

Test on your own instance (see the README).
Do not run scanners or load tests against `www.offensive.agency`. Never use the data of this site to connect to,
scan or attack a listed host.
