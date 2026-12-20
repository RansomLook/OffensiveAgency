// World map of the hosting countries: filters, day slider, playback and period mode.
// Data comes from /api/v1/map. The numbers are loaded once per filter set, so the slider never waits.
// The day mode shows the seven days ending on the chosen day (data.window): one day alone would only
// show the IPs scanned that day. The compare mode sets two of these seven-day counts side by side, from the
// same data: no request of its own.
(function () {
  var app = document.getElementById("map-app");
  if (!app) return;
  var $ = function (id) { return document.getElementById(id); };
  var AGENTS = JSON.parse(app.dataset.agents), BY_SLUG = {};
  AGENTS.forEach(function (a) { BY_SLUG[a.slug] = a; });
  // One hue, dim to bright: on a dark page the bright end is the high end.
  var STEPS = [[1, "#3d2c6e"], [5, "#563aa3"], [20, "#7049d4"], [100, "#9166f5"], [500, "#b99aff"], [2000, "#ebe0ff"]];
  var NONE = "#1d2029";
  // Change between two windows: red arm for more IPs, blue arm for fewer, same lightness per step (OKLab),
  // dim to bright with the size of the change, and a gray for "hosts, no change".
  var UP = [[1, "#75332d"], [5, "#97423b"], [20, "#ba534a"], [100, "#e1675c"], [500, "#ff958a"]];
  var DOWN = [[1, "#234b7d"], [5, "#2e61a0"], [20, "#3a78c5"], [100, "#4993ee"], [500, "#7dbaff"]];
  var ZERO = "#2b2e34";
  var form = $("map-filters"), svg = app.querySelector("svg.world"), wrap = $("map-wrap"), tip = $("map-tip");
  var slider = $("map-slider"), strip = $("map-strip"), dayIn = $("map-day"), fromIn = $("map-from"), toIn = $("map-to");
  var aIn = $("map-a"), bIn = $("map-b");
  var shapes = {}, names = {};
  svg.querySelectorAll("[data-cc]").forEach(function (el) {
    (shapes[el.dataset.cc] = shapes[el.dataset.cc] || []).push(el); names[el.dataset.cc] = el.dataset.name;
  });
  var data = null, mode = "day", idx = -1, timer = null, wantDay = null, seq = 0;
  var ia = -1, ib = -1, wantA = null, wantB = null, pairs = {};

  function win() { return data.window || data; }
  function fmt(n) { return n.toLocaleString("en-US"); }
  function label(cc) { return names[cc] || (cc === "??" ? "Unknown" : cc); }
  function step(n, steps, none) { var c = none; for (var i = 0; i < steps.length; i++) if (n >= steps[i][0]) c = steps[i][1]; return c; }
  function fill(n) { return step(n, STEPS, NONE); }
  function fillDelta(d) { return d > 0 ? step(d, UP, ZERO) : d < 0 ? step(-d, DOWN, ZERO) : ZERO; }
  function signed(n) { return n > 0 ? "+" + fmt(n) : n < 0 ? "−" + fmt(-n) : "0"; }
  function pct(a, b) { if (!a) return b ? "new" : "0%"; var v = 100 * (b - a) / a; return (v > 0 ? "+" : v < 0 ? "−" : "") + Math.abs(v).toFixed(1) + "%"; }
  function lastComplete() { return Math.max(0, data.days.length - 1 - (win().in_progress ? 1 : 0)); }

  // ── state <-> URL ──
  function filters() {
    var p = new URLSearchParams(), agents = [];
    form.querySelectorAll("input[name=agent]:checked").forEach(function (c) { agents.push(c.value); });
    if (agents.length) p.set("agent", agents.join(","));
    ["level", "kind", "cluster"].forEach(function (k) { if (form.elements[k].value) p.set(k, form.elements[k].value); });
    ["c2", "multi", "has_domain"].forEach(function (k) { if (form.elements[k].checked) p.set(k, "1"); });
    return p;
  }
  function query() {
    var p = filters();
    if (mode === "period") { if (fromIn.value) p.set("from", fromIn.value); if (toIn.value) p.set("to", toIn.value); }
    return p;
  }
  function saveUrl() {
    var p = query();
    if (mode === "period") p.set("mode", "period");
    else if (mode === "compare") { p.set("mode", "compare"); if (data) { p.set("a", data.days[ia]); p.set("b", data.days[ib]); } }
    else if (data && idx !== lastComplete()) p.set("day", data.days[idx]);
    var q = p.toString();
    history.replaceState(null, "", location.pathname + (q ? "?" + q : ""));
    var api = query().toString();
    $("map-json").href = app.dataset.api + (api ? "?" + api : "");
  }
  function restore() {
    var p = new URLSearchParams(location.search), agents = (p.get("agent") || "").split(",");
    form.querySelectorAll("input[name=agent]").forEach(function (c) { c.checked = agents.indexOf(c.value) >= 0; });
    ["level", "kind", "cluster"].forEach(function (k) { form.elements[k].value = p.get(k) || ""; });
    ["c2", "multi", "has_domain"].forEach(function (k) { form.elements[k].checked = p.get(k) === "1"; });
    if (p.get("mode") === "period" || p.get("mode") === "compare") mode = p.get("mode");
    fromIn.value = p.get("from") || ""; toIn.value = p.get("to") || ""; wantDay = p.get("day");
    wantA = p.get("a"); wantB = p.get("b");
  }

  // ── data ──
  function load() {
    var mine = ++seq, q = query().toString();
    app.classList.add("map-loading");
    fetch(app.dataset.api + (q ? "?" + q : ""), { headers: { Accept: "application/json" } })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error ? j.error.message : r.status); return j; }); })
      .then(function (j) {
        if (mine !== seq) return;
        var first = !data, keep = data && idx >= 0 ? data.days[idx] : wantDay;
        var keepA = data && ia >= 0 ? data.days[ia] : wantA, keepB = data && ib >= 0 ? data.days[ib] : wantB;
        data = j.data;
        var n = data.days.length;
        slider.max = n - 1;
        [dayIn, fromIn, toIn, aIn, bIn].forEach(function (el) { el.min = data.days[0]; el.max = data.days[n - 1]; });
        if (!fromIn.value) fromIn.value = data.period.from;
        if (!toIn.value) toIn.value = data.period.to;
        $("map-first").textContent = data.days[0]; $("map-last").textContent = data.days[n - 1];
        idx = keep ? nearest(keep) : lastComplete();   // open on the last complete day
        ib = keepB ? nearest(keepB) : lastComplete();   // compare: the last complete week against the week before
        ia = keepA ? nearest(keepA) : Math.max(0, ib - 7);
        if (ia > ib) { var swap = ia; ia = ib; ib = swap; }
        if (first) setMode(mode, true);
        drawStrip(); render();
      })
      .catch(function (e) { if (mine === seq) { $("map-total").textContent = "–"; $("map-sub").textContent = "Could not load the data: " + e.message; } })
      .then(function () { if (mine === seq) app.classList.remove("map-loading"); });
  }
  function nearest(day) {
    var best = 0;
    for (var i = 0; i < data.days.length; i++) if (data.days[i] <= day) best = i;
    return best;
  }
  function values() {
    var out = {}, cc;
    if (mode === "period") { for (cc in data.period.countries) out[cc] = data.period.countries[cc]; return out; }
    var w = win();
    for (cc in w.countries) if (w.countries[cc][idx]) out[cc] = w.countries[cc][idx];
    return out;
  }
  function agentsOf(cc) {
    var src = mode === "period" ? data.period.agents[cc] : win().agents[cc], out = [];
    for (var a in src || {}) { var v = mode === "period" ? src[a] : src[a][idx]; if (v) out.push([a, v]); }
    return out.sort(function (x, y) { return y[1] - x[1]; });
  }

  // ── drawing ──
  var current = {}, whole = 0;
  function render() {
    if (!data) return;
    if (mode === "compare") { renderCompare(); return; }
    $("map-side-title").textContent = "Top countries";
    current = values();
    whole = mode === "period" ? data.period.total : win().total[idx];
    for (var cc in shapes) {
      var n = current[cc] || 0;
      shapes[cc].forEach(function (el) {
        el.style.fill = fill(n);
        if (el.tagName === "circle") el.style.display = n ? "" : "none";
        el.classList.toggle("on", n > 0);
      });
    }
    var list = Object.keys(current).sort(function (a, b) { return current[b] - current[a]; });
    $("map-total").textContent = fmt(whole) + " IPs";
    $("map-sub").textContent = "in " + list.length + (list.length === 1 ? " country" : " countries") +
      (mode === "period" ? " from " + data.period.from + " to " + data.period.to : " over the 7 days ending " + data.days[idx] + (idx === data.days.length - 1 && win().in_progress ? " (day in progress)" : ""));
    $("map-count").textContent = list.length + " in total";
    var rank = $("map-rank"), top = list.length ? current[list[0]] : 1;
    rank.textContent = "";
    if (!list.length) { var none = document.createElement("p"); none.className = "muted"; none.textContent = "No host matches."; rank.appendChild(none); }
    list.slice(0, 15).forEach(function (cc) {
      var row = document.createElement("a"), lab = document.createElement("span"), track = document.createElement("span"),
        bar = document.createElement("span"), num = document.createElement("span");
      row.className = "bar-row"; row.href = hostsUrl(cc); row.title = label(cc) + ": " + fmt(current[cc]) + " IPs";
      lab.className = "bar-label"; lab.textContent = label(cc);
      track.className = "bar-track"; bar.className = "bar"; bar.style.width = Math.max(1.5, 100 * current[cc] / top) + "%"; bar.style.background = fill(current[cc]);
      num.className = "bar-num"; num.textContent = fmt(current[cc]);
      track.appendChild(bar); row.appendChild(lab); row.appendChild(track); row.appendChild(num); rank.appendChild(row);
    });
    if (mode === "day") { slider.value = idx; dayIn.value = data.days[idx]; }
    markStrip(); saveUrl();
  }
  function drawStrip() {
    var totals = win().total, peak = Math.max.apply(null, totals) || 1;
    strip.textContent = "";
    totals.forEach(function (v, i) {
      var b = document.createElement("i");
      b.style.height = Math.max(3, 100 * v / peak) + "%"; b.title = data.days[i] + ": " + fmt(v) + " IPs"; b.dataset.i = i;
      strip.appendChild(b);
    });
  }
  function markStrip() {
    Array.prototype.forEach.call(strip.children, function (b, i) {
      var d = data.days[i];
      b.className = mode === "period" ? (d >= data.period.from && d <= data.period.to ? "in" : "")
        : mode === "compare" ? (i === ib ? "now" : i === ia ? "ref" : "") : (i === idx ? "now" : "");
    });
  }
  function legend() {
    var box = $("map-legend"), lead = document.createElement("span");
    box.textContent = "";
    if (mode === "compare") { legendDelta(box); return; }
    lead.textContent = "IPs per country"; box.appendChild(lead);
    STEPS.forEach(function (s, i) {
      var el = document.createElement("span"), sw = document.createElement("i"), next = STEPS[i + 1];
      sw.style.background = s[1]; el.appendChild(sw);
      el.appendChild(document.createTextNode(next ? (next[0] - 1 === s[0] ? fmt(s[0]) : fmt(s[0]) + "–" + fmt(next[0] - 1)) : fmt(s[0]) + "+"));
      box.appendChild(el);
    });
    var small = document.createElement("span"), ring = document.createElement("i");
    ring.className = "ring"; small.appendChild(ring); small.appendChild(document.createTextNode("small territory")); box.appendChild(small);
  }
  function hostsUrl(cc) {
    var p = new URLSearchParams({ country: cc, scope: "all" }), f = form.elements;
    if (f.level.value) p.set("level", f.level.value);
    if (f.kind.value && f.kind.value !== "hosting") p.set("kind", f.kind.value);
    if (f.c2.checked) p.set("c2", "1");
    if (f.multi.checked) p.set("multi", "1");
    if (f.has_domain.checked) p.set("domain", "1");
    return app.dataset.hosts + "?" + p.toString() + "#hosts";
  }

  // ── compare: the seven days ending on day b against the seven days ending on day a ──
  function renderCompare() {
    var w = win(), cc, up = 0, down = 0;
    pairs = {}; current = {};
    for (cc in w.countries) {
      var a = w.countries[cc][ia] || 0, b = w.countries[cc][ib] || 0;
      if (a || b) { pairs[cc] = [a, b]; current[cc] = b - a; if (b > a) up++; else if (b < a) down++; }
    }
    for (cc in shapes) {
      var has = cc in pairs;
      shapes[cc].forEach(function (el) {
        el.style.fill = has ? fillDelta(current[cc]) : NONE;
        if (el.tagName === "circle") el.style.display = has ? "" : "none";
        el.classList.toggle("on", has);
      });
    }
    var before = w.total[ia], after = w.total[ib];
    whole = after;
    $("map-total").textContent = fmt(after) + " IPs";
    $("map-sub").textContent = signed(after - before) + " (" + pct(before, after) + ") over the 7 days ending " + data.days[ib] +
      (ib === data.days.length - 1 && w.in_progress ? " (day in progress)" : "") + ", against " + fmt(before) + " over the 7 days ending " + data.days[ia];
    $("map-side-title").textContent = "Largest changes";
    $("map-count").textContent = up + " up · " + down + " down";
    var list = Object.keys(current).filter(function (c) { return current[c]; })
      .sort(function (x, y) { return Math.abs(current[y]) - Math.abs(current[x]) || pairs[y][1] - pairs[x][1]; });
    var rank = $("map-rank"), top = list.length ? Math.abs(current[list[0]]) : 1;
    rank.textContent = "";
    if (!list.length) { var none = document.createElement("p"); none.className = "muted"; none.textContent = "No change between the two weeks."; rank.appendChild(none); }
    list.slice(0, 15).forEach(function (c) {
      var row = document.createElement("a"), lab = document.createElement("span"), track = document.createElement("span"),
        bar = document.createElement("span"), num = document.createElement("span"), d = current[c];
      row.className = "bar-row"; row.href = hostsUrl(c);
      row.title = label(c) + ": " + fmt(pairs[c][0]) + " → " + fmt(pairs[c][1]) + " IPs (" + pct(pairs[c][0], pairs[c][1]) + ")";
      lab.className = "bar-label"; lab.textContent = label(c);
      track.className = "bar-track"; bar.className = "bar"; bar.style.width = Math.max(1.5, 100 * Math.abs(d) / top) + "%"; bar.style.background = fillDelta(d);
      num.className = "bar-num"; num.textContent = signed(d);
      track.appendChild(bar); row.appendChild(lab); row.appendChild(track); row.appendChild(num); rank.appendChild(row);
    });
    aIn.value = data.days[ia]; bIn.value = data.days[ib];
    markStrip(); saveUrl();
  }
  function legendDelta(box) {
    var lead = document.createElement("span"), ramp = document.createElement("span");
    lead.textContent = "Change in IPs"; box.appendChild(lead);
    ramp.className = "ramp";
    function sw(color, title) { var i = document.createElement("i"); i.style.background = color; i.title = title; ramp.appendChild(i); }
    function txt(s) { var b = document.createElement("b"); b.textContent = s; ramp.appendChild(b); }
    function range(steps, k, word) { var next = steps[k + 1]; return fmt(steps[k][0]) + (next ? (next[0] - 1 === steps[k][0] ? "" : "–" + fmt(next[0] - 1)) : "+") + " " + word + " IPs"; }
    txt("−" + fmt(DOWN[DOWN.length - 1][0]));
    for (var k = DOWN.length - 1; k >= 0; k--) sw(DOWN[k][1], range(DOWN, k, "fewer"));
    sw(ZERO, "hosts, no change");
    for (k = 0; k < UP.length; k++) sw(UP[k][1], range(UP, k, "more"));
    txt("+" + fmt(UP[UP.length - 1][0]));
    box.appendChild(ramp);
    var zero = document.createElement("span"), z = document.createElement("i");
    z.style.background = ZERO; zero.appendChild(z); zero.appendChild(document.createTextNode("no change")); box.appendChild(zero);
    var small = document.createElement("span"), ring = document.createElement("i");
    ring.className = "ring"; small.appendChild(ring); small.appendChild(document.createTextNode("small territory")); box.appendChild(small);
  }
  function tipCompare(cc) {
    var p = pairs[cc];
    function line(name, value, color) {
      var r = document.createElement("span"), b = document.createElement("b");
      if (color) { var dot = document.createElement("i"); dot.style.background = color; r.appendChild(dot); }
      r.appendChild(document.createTextNode(name)); b.textContent = value; r.appendChild(b); tip.appendChild(r);
    }
    if (!p) { line("No host", ""); return; }
    line("7 days ending " + data.days[ia], fmt(p[0]));
    line("7 days ending " + data.days[ib], fmt(p[1]));
    line("Change", signed(p[1] - p[0]) + " · " + pct(p[0], p[1]));
    var src = win().agents[cc] || {}, rows = [];
    for (var a in src) { var d = (src[a][ib] || 0) - (src[a][ia] || 0); if (d) rows.push([a, d]); }
    rows.sort(function (x, y) { return Math.abs(y[1]) - Math.abs(x[1]); }).slice(0, 8).forEach(function (r) {
      var meta = BY_SLUG[r[0]];
      line(meta ? meta.name : r[0], signed(r[1]), meta ? meta.color : "#7b8494");
    });
  }

  // ── hover and click on the map ──
  function showTip(ev) {
    var el = ev.target.closest ? ev.target.closest("[data-cc]") : null;
    if (!el || !data) { tip.hidden = true; return; }
    var cc = el.dataset.cc, n = current[cc] || 0;
    tip.textContent = "";
    var head = document.createElement("strong"); head.textContent = label(cc) + " · " + cc; tip.appendChild(head);
    if (mode === "compare") { tipCompare(cc); place(ev); return; }
    var row = document.createElement("span"), val = document.createElement("b");
    row.appendChild(document.createTextNode(n ? "IPs" : "No host")); val.textContent = n ? fmt(n) + (whole ? " · " + (100 * n / whole).toFixed(1) + "%" : "") : "";
    row.appendChild(val); tip.appendChild(row);
    agentsOf(cc).slice(0, 8).forEach(function (a) {
      var r = document.createElement("span"), dot = document.createElement("i"), b = document.createElement("b"), meta = BY_SLUG[a[0]];
      dot.style.background = meta ? meta.color : "#7b8494"; b.textContent = fmt(a[1]);
      r.appendChild(dot); r.appendChild(document.createTextNode(meta ? meta.name : a[0])); r.appendChild(b); tip.appendChild(r);
    });
    place(ev);
  }
  function place(ev) {
    tip.hidden = false;
    var box = wrap.getBoundingClientRect(), x = ev.clientX - box.left, y = ev.clientY - box.top;
    tip.style.left = (x > box.width * 0.62 ? x - tip.offsetWidth - 14 : x + 14) + "px";
    tip.style.top = Math.max(4, Math.min(box.height - tip.offsetHeight - 4, y + 12)) + "px";
  }
  svg.addEventListener("mousemove", showTip);
  svg.addEventListener("mouseleave", function () { tip.hidden = true; });
  svg.addEventListener("click", function (ev) {
    var el = ev.target.closest("[data-cc]");
    if (el && (mode === "compare" ? pairs[el.dataset.cc] : current[el.dataset.cc])) location.href = hostsUrl(el.dataset.cc);
  });

  // ── controls ──
  function stop() { if (timer) { clearInterval(timer); timer = null; $("map-play").textContent = "▶ Play"; } }
  function go(i) { if (!data) return; idx = Math.max(0, Math.min(data.days.length - 1, i)); render(); }
  function setMode(m, silent) {
    mode = m; stop();
    app.querySelectorAll(".seg button").forEach(function (b) { b.classList.toggle("seg-on", b.dataset.mode === m); });
    $("ctl-day").hidden = m !== "day"; $("ctl-period").hidden = m !== "period"; $("ctl-compare").hidden = m !== "compare"; slider.hidden = m !== "day";
    legend();
    if (!silent) { if (m === "period") load(); else render(); }
  }
  app.querySelectorAll(".seg button").forEach(function (b) { b.addEventListener("click", function () { if (b.dataset.mode !== mode) setMode(b.dataset.mode); }); });
  slider.addEventListener("input", function () { stop(); go(+slider.value); });
  dayIn.addEventListener("change", function () { stop(); if (data && dayIn.value) go(nearest(dayIn.value)); });
  $("map-prev").addEventListener("click", function () { stop(); go(idx - 1); });
  $("map-next").addEventListener("click", function () { stop(); go(idx + 1); });
  $("map-play").addEventListener("click", function () {
    if (timer) { stop(); return; }
    if (!data) return;
    if (idx >= data.days.length - 1) go(0);
    $("map-play").textContent = "❚❚ Pause";
    timer = setInterval(function () { if (idx >= data.days.length - 1) stop(); else go(idx + 1); }, 650);
  });
  strip.addEventListener("click", function (ev) {
    if (!ev.target.dataset.i) return;
    if (mode === "day") { stop(); go(+ev.target.dataset.i); }
    else if (mode === "compare") { ib = +ev.target.dataset.i; if (ia >= ib) ia = Math.max(0, ib - 7); render(); }
  });
  function compare() {
    if (!data || !aIn.value || !bIn.value) return;
    ia = nearest(aIn.value); ib = nearest(bIn.value);
    if (ia > ib) { var swap = ia; ia = ib; ib = swap; }
    render();
  }
  aIn.addEventListener("change", compare); bIn.addEventListener("change", compare);
  function period() {
    if (!fromIn.value || !toIn.value) return;
    if (fromIn.value > toIn.value) { if (this === fromIn) toIn.value = fromIn.value; else fromIn.value = toIn.value; }
    load();
  }
  fromIn.addEventListener("change", period); toIn.addEventListener("change", period);
  var wait = null;
  form.addEventListener("change", function () { clearTimeout(wait); wait = setTimeout(load, 120); });
  form.addEventListener("reset", function () { setTimeout(load, 0); });
  form.addEventListener("submit", function (ev) { ev.preventDefault(); });

  restore(); legend(); load();
})();
