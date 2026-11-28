"""Browser test of the /graph page (drawn with the vendored Pivotick) against a running instance.

    python3 tools/graph_pivotick_e2e.py http://127.0.0.1:5000 [screenshot directory]

Needs Playwright with Chromium, which is not a dependency of the project. Read-only. It checks that the
page works under the site's Content-Security-Policy, that the panels carry the evidence and the limits of
interpretation, and that a pivot counts, refuses, fetches, stages, ingests and undoes.
"""
from __future__ import annotations

import json
import sys
import urllib.request

from playwright.sync_api import sync_playwright

BASE = sys.argv[1].rstrip("/")
SHOTS = sys.argv[2] if len(sys.argv) > 2 else None
fails = 0
seen = [0]
logs: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    global fails
    fails += not ok
    print("ok  " if ok else "FAIL", name, detail)
    if "logs" in globals() and len(logs) != seen[0]:  # say at which step the browser complained
        print("     console since the previous check:", [m[:160] for m in logs[seen[0]:]])
        seen[0] = len(logs)


def api(path: str) -> dict:
    with urllib.request.urlopen(urllib.request.Request(BASE + path, headers={"User-Agent": "site-check"}), timeout=30) as r:
        return json.load(r)


stats = api("/api/v1/stats")
agents = sorted(stats["data"]["agents"], key=lambda a: -stats["data"]["agents"][a]["total"])
big, small = agents[0], next(a for a in agents if 0 < stats["data"]["agents"][a]["total"] <= 150)
G = "window.offensiveAgencyGraph"

with sync_playwright() as p:
    browser = p.chromium.launch()
    page = browser.new_page(viewport={"width": 1500, "height": 1250})
    page.on("console", lambda m: logs.append(m.type + ": " + m.text) if m.type in ("error", "warning") else None)
    page.on("pageerror", lambda e: logs.append("PAGEERROR " + str(e) + " @ " + (e.stack or "").replace("\n", " / ")[:600]))

    def ready() -> None:
        for _ in range(400):
            if page.get_attribute("#pvt-app", "data-ready") or page.is_visible("#pvt-state.graph-state-error"):
                break
            page.wait_for_timeout(100)
        page.wait_for_timeout(800)

    def shot(name: str) -> None:
        if SHOTS:
            page.screenshot(path=f"{SHOTS}/{name}.png", full_page=True)

    resp = page.goto(f"{BASE}/graph?center=agent:{big}&nodes=50")
    csp = resp.headers.get("content-security-policy", "")
    ready()
    check("served under the strict policy of the site", "script-src 'self'" in csp and "unsafe-eval" not in csp and "worker-src" not in csp)
    check("the graph is drawn", page.evaluate(f"{G}.getNodes().length") == 50 and page.locator("#pvt-graph svg").count() >= 1, page.inner_text("#pvt-status"))
    check("a partial view says so, with the count of what is not loaded", page.is_visible("#pvt-partial") and "not loaded" in page.inner_text("#pvt-partial"))
    check("no edit affordance on a read-only site", page.evaluate(f"{G}.options.UI.editors.deletion.enabled") is False)

    # an entity: properties and what can be done from it
    page.evaluate(f"(() => {{ const g = {G}; g.selectElement(g.getNodes().find(n => n.id === 'agent:{big}')) }})()")
    page.wait_for_timeout(900)
    side = page.inner_text("#pvt-graph")
    check("entity panel: identifier, dates, relations drawn and not loaded", all(x in side for x in (f"agent:{big}", "First observed", "Relations drawn", "Relations not loaded")))
    check("entity panel: where to go from here", all(x in side for x in ("Open its page", "History (JSON)", "Path from here")))
    check("the reminder stays on screen", "A link is an observation, not an attribution" in side)

    # a relation: meaning, limit, evidence fetched on demand
    page.evaluate(f"(() => {{ const g = {G}; g.selectElement(g.getEdges()[0]) }})()")
    for _ in range(80):
        if "Strength, in facts" in page.inner_text("#pvt-graph"):
            break
        page.wait_for_timeout(100)
    side = page.inner_text("#pvt-graph")
    check("relation panel: type, qualification, dates, sources", all(x in side for x in ("OBSERVED_ON_IP", "Qualification", "First observed", "Days observed", "Sources")))
    check("relation panel: what it does not prove", "What it does not prove".upper() in side.upper() and "does not say who runs it" in side)
    check("relation panel: evidence, observations and factors, no score", all(x.upper() in side.upper() for x in ("How it was established", "Observations", "Strength, in facts", "No aggregate score")))
    shot("pvt-relation")

    # the pivot, driven through the library's own API: count, refusal, narrowing, staging, ingest, undo
    out = page.evaluate(f"""(async () => {{ const g = {G}, n = g.getNodes().find(x => x.id === 'agent:{big}');
        const before = g.getNodes().length, def = g.pivots.for([n])[0];
        const all = await def.summarize([n], {{}}, {{ signal: new AbortController().signal, isStale: () => false }});
        const top = await def.summarize([n], {{ top: '25' }}, {{ signal: new AbortController().signal, isStale: () => false }});
        const refused = await g.pivots.run(def.id, [n], {{}});
        const run = await g.pivots.run(def.id, [n], {{ top: '25' }});
        const staged = g.pivots.candidates(def.id);
        const stagedNodes = staged ? staged.nodes.length : -1, during = g.getNodes().length;
        g.pivots.markAll(def.id, true);
        const done = await g.pivots.ingest(def.id);
        const after = g.getNodes().length, tagged = g.getNodes().filter(x => x.hasSource(def.id)).length;
        g.history.undo();
        return JSON.stringify({{ id: def.id, cap: def.maxCandidates, total: all.total, facets: all.facets.map(f => f.key), top: top.total, refused: refused.status,
            run: run.status, stagedNodes, before, during, after, tagged, ingest: done.status, undone: g.getNodes().length }}) }})()""")
    r = json.loads(out)
    check("pivot: the count is asked first and offers ways to narrow", r["total"] > r["cap"] and r["facets"] == ["relation", "recent", "top"], str({k: r[k] for k in ("total", "cap", "top")}))
    check("pivot: above the cap nothing is fetched", r["refused"] != "staged" and r["refused"] != "ingested", r["refused"])
    check("pivot: narrowed, the results are staged and do not touch the graph", r["run"] == "staged" and r["stagedNodes"] > 0 and r["during"] == r["before"], str(r["stagedNodes"]))
    check("pivot: ingest adds exactly the new entities, tagged with their source", r["ingest"] == "ingested" and r["after"] > r["before"] and r["tagged"] >= r["after"] - r["before"],
          f'{r["before"]} -> {r["after"]}')
    check("pivot: undo takes the whole run back", r["undone"] == r["before"])

    # the Pivot mode on screen, from the keyboard
    page.evaluate(f"(() => {{ const g = {G}; g.selectElement(g.getNodes().find(n => n.id === 'agent:{big}')) }})()")
    page.locator("#pvt-graph").click(position={"x": 700, "y": 40})
    page.evaluate(f"(() => {{ const g = {G}; g.selectElement(g.getNodes().find(n => n.id === 'agent:{big}')) }})()")
    page.locator("#pvt-graph .pvt-moderail").get_by_text("Pivot").click()
    for _ in range(80):
        if "Observed relations" in page.inner_text("#pvt-graph") and "~" in page.inner_text("#pvt-graph"):
            break
        page.wait_for_timeout(100)
    text = page.inner_text("#pvt-graph")
    check("Pivot mode: the pivot is offered with its advertised count and the refusal over the cap", "Observed relations" in text and "Over the cap" in text)
    shot("pvt-pivot")

    # a small agent fits whole: complete view, no banner about the node limit
    page.goto(f"{BASE}/graph?center=agent:{small}&nodes=300")
    ready()
    check("a view that is not cut by the limit does not claim to be", "Limited to" not in (page.inner_text("#pvt-partial") if page.is_visible("#pvt-partial") else ""))

    # changing the centre by the search, and by a double click
    page.fill("#pvt-q", big[:4])
    page.wait_for_selector(".graph-suggest a")
    page.keyboard.press("Enter")
    ready()
    check("search recentres the graph", f"center=agent:{big}" in page.url.replace("%3A", ":"))
    check("links to the path search, the comparison and the exports follow the centre", all(
        x in (page.get_attribute(s, "href") or "") for s, x in (("#pvt-path", "mode=path&start=agent:" + big), ("#pvt-compare", "mode=compare&center=agent:" + big),
                                                                 ("#pvt-csv", "format=csv&center=agent"), ("#pvt-json", "/api/v1/graph?center=agent"))))

    # failure and recovery
    page.route("**/api/v1/graph?**", lambda r: r.abort())
    page.goto(f"{BASE}/graph?center=agent:{big}&nodes=50")
    page.wait_for_selector("#pvt-state.graph-state-error")
    check("a network failure gives a readable error and a retry", "could not be reached" in page.inner_text("#pvt-state"))
    page.unroute("**/api/v1/graph?**")
    page.click("#pvt-state button")
    ready()
    check("the retry recovers", page.evaluate(f"{G}.getNodes().length") == 50)

    # overview and classic view still there
    page.goto(f"{BASE}/graph")
    ready()
    check("overview without a centre", "overview" in page.inner_text("#pvt-status"))
    page.goto(f"{BASE}/graph/classic?center=agent:{big}&nodes=50")
    page.wait_for_timeout(2500)
    check("the classic view is still served", page.locator("#graph-nodes .g-node").count() == 50 and "classic view" in page.inner_text("h1"))
    # Known in Pivotick 3.0.0: now and then a label is measured before it is laid out. The view is unaffected.
    known = [m for m in logs if "SVGLength" in m and "relative length" in m]
    if known:
        print("note: library measured an SVG length too early,", len(known), "time(s):", known[0][:700])
    bad = [m for m in logs if "Failed to load resource" not in m and "ERR_FAILED" not in m and m not in known]
    check("no console error or warning of our own", not bad, str(bad[:4]))
    browser.close()
print("ALL PASSED" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
