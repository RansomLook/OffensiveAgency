# Pivotick (vendored)

Graph library used by the `/graph` page. Copied as published, not built here: the site has no JavaScript build chain.

| | |
|---|---|
| Version | 3.0.0 (2026-10-16) |
| Source | https://github.com/Pivotick/Pivotick, release asset `pivotick-dist.zip` |
| Archive SHA-256 | `78ccefad8485a9fa6a87d3ef109a234aa1c4c3c3300cc56c63a6bede25d18617` |
| Licence | MIT, see `LICENSE` |
| Files kept | `pivotick.iife.js` (browser bundle, everything included), `pivotick.css`; checksums in `SHA256SUMS` |

Upgrading is a deliberate act: the project ships breaking changes in its major versions. Read its CHANGELOG, replace
the two files, update this table and `SHA256SUMS`, then run `python3 tools/graph_pivotick_e2e.py <url>`.

The library makes no network request of its own and needs neither `eval` nor inline scripts. Its layout Web Worker is
loaded from a `blob:` URL, which the site's Content-Security-Policy refuses: the page sets `simulation.useWorker: false`
and the layout runs on the main thread.
