# Relationship graph: audit, decisions and acceptance

Reference for the `/graph` module. It answers the specification "Relationship Graph v2" (27 November 2026):
what the repository offered, what was decided, what is delivered, what is not.

**Rule that nothing here may break: an observed relation is not an attribution.** No screen, export or API answer
says or implies that two entities share an operator because they share an address, a network, a hoster, a
certificate, a port, a service, a cluster rule or a path.

## 1. Audit of the repository (step 0)

| Topic | Finding |
|---|---|
| Back end | Flask, one blueprint for the public API (`website/web/api.py`): every endpoint is declared with `@route`, which feeds the URL map, the parameter check, the OpenAPI document and the HTML documentation |
| Store | Valkey over a unix socket, six logical databases (`agentlook/store.py`). No SQL, so no migration files |
| Front end | Server-rendered Jinja templates, plain JavaScript files, no framework, no bundler, no TypeScript. CSP `script-src 'self'`: no inline script, no third-party script |
| Graph drawing | No library. `static/js/graph.js` is a force layout on SVG written for v1; `map.js` follows the same approach |
| Data | ONYPHE `ctiscan` and `ctiurl`, plus an optional external source. One document per scan; the tracker keeps daily sets of the IPs seen per agent (`day:<day>:<slug>`) and per source (`oday`, `xday`) |
| Relations (v1) | `agentlook/graph.py` builds relation records, `store.save` merges them into `rel:<TYPE>` at each collection, never deleting |
| Authentication | None. The site is public and read-only, with no accounts and no session |
| Tests | Offline scripts on an in-memory stand-in for Valkey (`tools/offline_test.py`, `api_test.py`, `graph_test.py`). `mypy` is configured. No JavaScript test runner |
| Limits found in v1 | Node limit 600 (5 000 for exports), depth 3, no pagination of neighbours, no relation endpoint, evidence aggregated per relation, period filter only |

Plan that followed: extend the existing module in place (same blueprint, same store keys, same page), in the order of
the specification: traceability and relation detail, bounded expansion, paths, comparison, explanatory factors, then
saving and enriched exports.

## 2. Decisions (annex B of the specification)

| Question | Decision | Why |
|---|---|---|
| Graph library | Keep the home-made SVG layout | It works, the CSP forbids third-party scripts, and the project has no build chain. Measured: 600 entities stay interactive; the layout runs in slices of 10 ms per frame so the page never blocks |
| Source of the observations | One observation per UTC day a relation was recorded | The tracker keeps days, not scan documents. For an agent on an IP the daily sets are exact and say which source saw the address that day. Other relations keep the days of their collections (`days`, capped at 400, plus `count`) |
| Source record identifiers | `source_record_id` is always `null` | ONYPHE documents carry no identifier the tracker keeps. Nothing is invented; each observation links to the record of the address instead |
| Hidden-relation counters | Exact, computed on the in-memory graph under the current filters | `available`, `shown`, `hidden` on every node; `meta.counts.relationships_available` for the answer |
| Pagination | Opaque cursor on `/neighbors`, stable order (most connected, then most recent, then identifier) | The order is deterministic, so a cursor is an offset. It is encoded so that clients do not build it |
| Volume and thresholds | 150 entities by default, 600 at most on screen, 200 per batch, paths: 6 steps, 25 paths, 2 s and 400 000 steps | Measured on a month of real data (about 45 000 relations): index built in 0.4 s per worker, cuts in 10 to 30 ms, a path search in a few ms. To be measured again on the production store |
| Authentication | None exists, so nothing is stored per user | See saved views |
| Saved views and sharing | Saved in the browser (`localStorage`), exchanged as versioned JSON files | The specification forbids an unprotected public link and asks for local saving when the application has no authorisation model. The `investigations` endpoints are therefore **not created** |
| Picture export | SVG and PNG, produced in the browser from the drawing | Reliable with the existing technology; each picture carries its legend, its date and the "partial view" mention |
| Score | No aggregate score. `confidence_score` and `confidence_model_version` are `null`; `confidence_factors` lists facts | The sources are not calibrated and ONYPHE `ctiscan` and `ctiurl` are one provider. A number would read as a probability it is not |

Names that differ from the proposed contracts, on purpose:

- Routes live under `/api/v1/graph`, like the rest of the public API, and answers keep its envelope (`meta`, `data`).
- `start` and `end` instead of `source` and `target` on `/paths`: `source` already means "which source saw the host" on `/hosts`.
- `batch` instead of `limit` on `/neighbors`, `nodes` instead of `limit` on `/graph`: `limit` is the page size of the paged endpoints.
- `types`, `relations`, `confidence` instead of `entity_types[]`, `relationship_types[]`, `qualifications[]`: the API takes comma-separated lists everywhere.
- `at_a`, `at_b` and a `window` in days on `/diff`: an address is scanned about once a week, so a single day would call "not observed" what was simply not scanned that day.
- `center` stays optional on `/graph`: without it the answer is the overview of v1.
- Dates are UTC days (`YYYY-MM-DD`), stated as `time_precision` in every answer. The tracker has no finer timestamp.

## 3. Model

Entities are identified by `type:value` in canonical form (lower-case names and fingerprints, upper-case `AS` numbers).
A relation record in `rel:<TYPE>`, keyed by `<source>\t<target>`:

```json
{"first": "2026-11-04", "last": "2026-11-26", "confidence": "confirmed", "sources": ["ctiscan", "external"],
 "days": ["2026-11-04", "2026-11-19", "2026-11-26"], "count": 3, "evidence": {"families": ["favicon", "title"], "ports": [8787]}}
```

Merging (`graph.merge_one`): the first day only moves back, the last day only forward, a confirmed relation is never
downgraded, days are united and counted once. Records written before `days` existed keep their first and last day and
say so in `observations_note`. No migration is needed and none is reversible to write: old and new records are read alike.

## 4. Limits that the interface states

- A cut is bounded. It says "Partial view" whenever the node limit was reached or a drawn entity has relations that are not loaded.
- Expansion is explicit, by batches, per relation type and entity type. A batch that only returns entities already drawn is passed over, at most eight requests in a row.
- A path search stops at its budget and then says "partial": an empty answer in that case does not mean that no path exists.
- A path does not pass through an agent, an ASN, a hoster or a port unless asked: thousands of unrelated hosts share them.
- "Not observed" in a comparison is never worded as removed. A first window that starts before the history is flagged.
- For relations other than an agent on an IP, presence at a date uses the days of the collections and the first-to-last interval (`time_basis`).
- Past network metadata of an address is not kept: metadata changes cannot be compared (`metadata_changes: null`).
- A certificate is drawn in the first cut only when two addresses present it; expansion returns them all.

## 5. Acceptance criteria

Checked by `tools/graph_v2_test.py` (API, controlled data set) and `tools/graph_e2e.py` (browser, running instance).

| Criterion | Status | Where it is checked |
|---|---|---|
| CA-01 relation detail, and an explicit note when no observation exists | covered | API and browser |
| CA-02 bounded expansion with added, passed over and remaining counts | covered | API and browser |
| CA-03 no false exhaustiveness | covered | API (`complete`, `truncated`, counters) and browser (banner) |
| CA-04 no duplicate after repeated expansion | covered | API (batches never overlap) and browser (drawn nodes) |
| CA-05 paths within limits with the evidence of each step; explicit empty answer | covered | API (cycle, dense graph, no path) and browser |
| CA-06 nothing presented as proof of a common operator | covered | API (`proves_common_ownership`, caveats) and browser (wording on screen) |
| CA-07 both, appeared, not observed; never "removed" | covered | API and browser |
| CA-08 filters change graph and counters alike; chips; reset | covered | API and browser |
| CA-09 a saved view restores centre, filters and what was loaded | covered for local saving | browser. Access control is **not applicable**: nothing is stored on the server |
| CA-10 exports follow the view, carry the schema version and say when partial | covered | API (JSON, CSV, GraphML) and browser (SVG, PNG) |
| CA-11 network error, timeout, invalid answer: readable error and retry | covered | browser (aborted request, non-JSON answer, retry) |
| CA-12 v1 search, filters, selection, zoom, rearrange, exports | covered | `graph_test.py`, API and browser |

## 6. Move to Pivotick (27 November 2026)

Decision reversed on the graph library after reading Pivotick 3.0.0 and trying it on the tracker's data: it runs under the
site's Content-Security-Policy unchanged, and its pivots (count first, cap, narrowing, staged results, provenance, undo) do
what the home-made expansion did, with a data table, a filtering legend, a minimap and node grouping on top.

| Topic | State |
|---|---|
| `/graph` | drawn with the vendored library; glue in `static/js/graph-pivotick.js` |
| `/graph/classic` | the earlier view, kept for the path search and the comparison of two dates, which the library does not provide |
| API | unchanged. The pivot counts with `/neighbors?batch=1` per relation type and fetches with `/neighbors` |
| Editing, notes, deletion | switched off: the site is read-only |
| Layout worker | off (`blob:` workers are refused by the CSP); measured 1.4 s for 150 entities, 2.7 s for 600 |
| Saved views, SVG and PNG pictures | only in the classic view for now |
| Keyboard | the library's shortcuts and its data table; nodes are no longer reachable with Tab as they are in the classic view |
| Known library defect | now and then d3-zoom reads an SVG length before layout and throws `Could not resolve relative length`; the view is unaffected. The browser test reports it without failing |

Still to do: a count endpoint so that a pivot costs one request instead of one per relation type; pivots named for what an
analyst asks (addresses of an agent, names of an address, addresses of a certificate); path and comparison as modes of the
new view; then retire `graph.js`.

## 7. Not delivered

- Server-side saved investigations and sharing links (`POST/GET/PUT/DELETE /investigations`): no authentication exists to protect them.
- An aggregate confidence score: the data does not support one. The factors are delivered instead.
- Metadata changes over time in the comparison: the store keeps the current values only.
- Observation identifiers of the source: the source provides none that the tracker keeps.
- A JavaScript unit-test runner: the project has none; the browser test covers the interface.
- Timing instrumentation in production logs: only `search_ms` on `/paths` is reported.
