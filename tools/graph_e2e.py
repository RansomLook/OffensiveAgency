"""Browser test of the classic graph page (/graph/classic) against a running instance.

    python3 tools/graph_e2e.py http://127.0.0.1:5000 [screenshot directory]

Needs Playwright with Chromium, which is not a dependency of the project. It only reads: it drives the
page as an analyst would (selection, relation detail, expansion, filters, paths, comparison, saved view,
keyboard, small screen, network failure, picture export) and fails on any console error.
"""
from __future__ import annotations

import json
import sys
import urllib.request

from playwright.sync_api import sync_playwright

BASE = sys.argv[1].rstrip("/")
SHOTS = sys.argv[2] if len(sys.argv) > 2 else None
fails = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global fails
    fails += not ok
    print("ok  " if ok else "FAIL", name, detail)


def api(path: str) -> dict:
    with urllib.request.urlopen(BASE + path, timeout=30) as r:
        return json.load(r)


stats = api("/api/v1/stats")
agent = max(stats["data"]["agents"], key=lambda a: stats["data"]["agents"][a]["total"])
# two addresses known to be linked: by a shared certificate, or (before certificates are collected) by a shared name
shared = next((g for g in api("/api/v1/graph/clusters?rule=certificate&limit=50")["data"] if g["members"].get("ip", 0) >= 2), None) \
    or next(g for g in api("/api/v1/graph/clusters?rule=names&limit=200")["data"] if 2 <= g["members"].get("ip", 0) and g["size"] <= 10)
ip_a, ip_b = [m for m in shared["sample"] if m.startswith("ip:")][:2]
days = api("/api/v1/status")["data"]
ref = api("/api/v1/status")["meta"]["ref_day"]
first = days["first_day"]

with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(viewport={"width": 1440, "height": 1100}, accept_downloads=True)
    page = ctx.new_page()
    errors: list[str] = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append("PAGEERROR " + str(e)))

    def shot(name: str) -> None:
        if SHOTS:
            page.screenshot(path=f"{SHOTS}/{name}.png")

    def count(sel: str) -> int:
        return page.locator(sel).count()

    def status() -> str:
        return page.inner_text("#graph-status")

    def settle(ms: int = 1500) -> None:
        # the page forbids evaluated scripts (CSP): wait by reading the status, not with a script predicate
        for _ in range(100):
            if "Loading" not in status():
                break
            page.wait_for_timeout(100)
        page.wait_for_timeout(ms)

    def grows(beyond: int) -> None:
        for _ in range(100):
            if count("#graph-nodes .g-node") > beyond and "Loading" not in page.inner_text("#graph-panel .graph-expand-msg"):
                return
            page.wait_for_timeout(100)

    # ── graph mode: selection, expansion, collapse ──
    page.goto(f"{BASE}/graph/classic?center=agent:{agent}&nodes=50")
    settle(2500)
    n0 = count("#graph-nodes .g-node")
    check("graph loads and says it is partial", n0 == 50 and page.is_visible("#graph-partial") and "not loaded" in page.inner_text("#graph-partial"), status())
    check("the centre is selected and shows its counters", "Not loaded" in page.inner_text("#graph-panel") and "Explore relations" in page.inner_text("#graph-panel"))
    page.click("#graph-panel button:has-text('Explore relations')")
    grows(n0)
    n1 = count("#graph-nodes .g-node")
    msg = page.inner_text("#graph-panel .graph-expand-msg")
    check("CA-02 expansion adds a bounded batch and reports it", 0 < n1 - n0 <= 25 and "left to explore" in msg, msg)
    page.click("#graph-panel button:has-text('Load the next batch')")
    grows(n1)
    page.wait_for_timeout(400)
    n2 = count("#graph-nodes .g-node")
    labels = page.eval_on_selector_all("#graph-nodes .g-node", "els => els.map(e => e.getAttribute('aria-label'))")
    check("CA-04 no duplicate after a second batch", n2 > n1 and len(labels) == len(set(labels)), f"{n0} -> {n1} -> {n2}")
    shot("e2e-expand")
    page.click("#graph-panel button:has-text('Collapse')")
    page.wait_for_timeout(500)
    check("collapse removes what the expansion added", count("#graph-nodes .g-node") == n0)

    # ── relation detail with its observations ──
    page.locator("#graph-edges .g-edge .edge-hit").first.click(force=True)
    page.wait_for_selector("#graph-panel h3:has-text('Observations')")
    text = page.inner_text("#graph-panel")
    check("CA-01 relation panel: type, qualification, dates, method, limit, observations", all(
        x in text for x in ("Type and qualification", "First observed", "Days observed", "How it was established", "Limit:", "Strength, in facts")))
    check("CA-06 the limit of the relation is on screen", "does not say who runs it" in text or "not a proof" in text or "never a common" in text or "not an attribution" in text)
    if not count("#graph-panel .graph-obs details[open]"):  # a single observation is shown open
        page.locator("#graph-panel .graph-obs summary").first.click()
    check("each observation opens on its own", "Observation" in page.inner_text("#graph-panel .graph-obs details[open]"))
    shot("e2e-relation")

    # ── filters as chips ──
    page.click("label.chip:has(input[name=confidence][value=probable])")
    settle()
    check("CA-08 an active filter is shown as a chip", "qualification:" in page.inner_text("#graph-chips") and "confidence=" in page.url)
    page.click("#graph-chips .graph-chip button")
    settle()
    check("CA-08 removing the chip removes the filter", "confidence=" not in page.url and "No filter" in page.inner_text("#graph-chips"))
    page.select_option("select[name=agent]", agent)
    settle()
    page.click("#graph-reset")
    settle()
    check("reset puts the filters back and keeps the centre", "agent=" not in page.url.split("center=")[1] and f"center=agent" in page.url)

    # ── keyboard ──
    page.locator("#graph-nodes .g-node").nth(3).focus()
    page.keyboard.press("Enter")
    page.wait_for_timeout(300)
    check("keyboard: Enter selects the focused node", "Identifier" in page.inner_text("#graph-panel") and count("#graph-nodes .g-node.sel") == 1)

    # ── path mode ──
    page.goto(f"{BASE}/graph/classic?mode=path&start={ip_a}&end={ip_b}")
    settle(2000)
    text = page.inner_text("#graph-panel")
    check("CA-05 paths are listed with their steps", "Path 1" in text and "weakest link" in text and count("#graph-panel .graph-steps li") >= 2, status())
    check("CA-06 a path is not an attribution, on screen", "does not show that its two ends share an operator" in text)
    check("the path is drawn and highlighted", count("#graph-edges .g-edge.on-path") >= 2)
    page.locator("#graph-panel .graph-why").first.click()
    page.wait_for_selector("#graph-panel h3:has-text('Observations')")
    check("evidence of a step is one click away", "Rule and evidence" in page.inner_text("#graph-panel"))
    shot("e2e-path")
    page.goto(f"{BASE}/graph/classic?mode=path&start={ip_a}&end={ip_b}&max_hops=1")  # two addresses are never linked directly
    settle()
    check("CA-05 no path: an explicit empty state", page.is_visible("#graph-state") and "No path" in page.inner_text("#graph-state") + status())

    # ── compare mode ──
    page.goto(f"{BASE}/graph/classic?mode=compare&center=agent:{agent}&at_a={first}&at_b={ref}&nodes=150")
    settle(2500)
    check("CA-07 comparison counts appeared and not observed", "appeared" in status() and "not observed" in status(), status())
    check("CA-07 the wording stays careful", "not a proof of removal" in page.inner_text("#graph-panel") and "removed" not in page.inner_text("#graph-panel").replace("not a proof of removal", ""))
    check("CA-07 differences carry a sign, not only a colour", count("#graph-svg .st-mark") > 0)
    shot("e2e-compare")

    # ── saved view ──
    page.goto(f"{BASE}/graph/classic?center=agent:{agent}&nodes=50")
    settle(2500)
    page.click("#graph-panel button:has-text('Explore relations')")
    grows(50)
    grown = count("#graph-nodes .g-node")
    page.click("#graph-save")
    page.fill("#graph-saved-list input[type=text]", "E2E view")
    page.fill("#graph-saved-list textarea", "note of the analyst")
    page.click("#graph-saved-list button:has-text('Save the current view')")
    page.wait_for_selector("#graph-saved-list .graph-saved-items li")
    page.goto(f"{BASE}/graph/classic")
    settle()
    page.click("#graph-saved")
    check("CA-09 the saved view is listed after a reload, with its notes", "E2E view" in page.inner_text("#graph-saved-list") and "note of the analyst" in page.inner_text("#graph-saved-list"))
    page.click("#graph-saved-list .graph-saved-items button:text-is('Open')")
    page.wait_for_timeout(800)
    check("CA-09 it restores the centre, the filters and what was loaded by hand", count("#graph-nodes .g-node") == grown and f"center=agent:{agent}" in page.url.replace("%3A", ":")
          and "Saved view" in page.inner_text("#graph-partial"), f"{grown} entities")
    with page.expect_download() as dl:
        page.click("#graph-saved")
        page.click("#graph-saved-list .graph-saved-items button:has-text('Download')")
    saved = json.load(open(dl.value.path(), encoding="utf-8"))
    check("CA-09 the file is versioned and self-contained", saved["version"] == 1 and saved["title"] == "E2E view" and len(saved["graph"]["nodes"]) == grown
          and not any(k in json.dumps(saved) for k in ("raw_dir", "api_key")))

    # ── pictures ──
    with page.expect_download() as dl:
        page.click("#graph-svg-export")
    svg_text = open(dl.value.path(), encoding="utf-8").read()
    check("CA-10 SVG picture carries the legend and the date", "Generated" in svg_text and "not an attribution" in svg_text and svg_text.count("<path") >= grown)
    with page.expect_download() as dl:
        page.click("#graph-png-export")
    check("CA-10 PNG picture is produced", open(dl.value.path(), "rb").read(8) == b"\x89PNG\r\n\x1a\n")

    # ── failure and recovery ──
    page.route("**/api/v1/graph?**", lambda r: r.abort())
    page.goto(f"{BASE}/graph/classic?center=agent:{agent}&nodes=50")
    page.wait_for_selector("#graph-state.graph-state-error")
    check("CA-11 a network failure gives a readable error and a retry", "could not be reached" in page.inner_text("#graph-state") and count("#graph-state button") == 1)
    page.unroute("**/api/v1/graph?**")
    page.click("#graph-state button")
    settle(1500)
    check("CA-11 the retry recovers", count("#graph-nodes .g-node") == 50)
    page.route("**/api/v1/graph?**", lambda r: r.fulfill(status=200, content_type="text/html", body="<html>gateway</html>"))
    page.goto(f"{BASE}/graph/classic?center=agent:{agent}&nodes=50")
    page.wait_for_selector("#graph-state.graph-state-error")
    check("CA-11 an answer that is not JSON is an error, not an empty graph", "could not be read" in page.inner_text("#graph-state"))
    page.unroute("**/api/v1/graph?**")

    # ── small screen, and non-regression of v1 ──
    page.set_viewport_size({"width": 820, "height": 1000})
    page.goto(f"{BASE}/graph/classic?center=agent:{agent}&nodes=50")
    settle(2000)
    box = page.locator("#graph-svg").bounding_box()
    check("small screen: the graph and the panel stack and stay usable", box["width"] > 500 and page.locator("#graph-panel").bounding_box()["y"] > box["y"] + box["height"] - 5)
    shot("e2e-small")
    page.set_viewport_size({"width": 1440, "height": 1100})
    page.fill("#graph-q", agent[:4])
    page.wait_for_selector("#graph-suggest button")
    page.keyboard.press("Enter")
    settle(1500)
    check("CA-12 search, zoom, rearrange and exports still work", "center=" in page.url and all(page.is_enabled(s) for s in ("#graph-zoom-in", "#graph-fit", "#graph-relayout"))
          and all(x in page.get_attribute("#graph-" + f, "href") for f, x in (("csv", "format=csv"), ("graphml", "format=graphml"), ("json", "/api/v1/graph"))))
    page.click("#graph-zoom-in")
    page.click("#graph-relayout")
    page.wait_for_timeout(600)
    real = [e for e in errors if "ERR_FAILED" not in e and "Failed to load resource" not in e]
    check("no console error", not real, str(real[:5]))
    browser.close()
print("ALL PASSED" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
