// World map of the hosting countries: filters, day slider, playback and period mode.
// Data comes from /api/v1/map. The numbers are loaded once per filter set, so the slider never waits.
// The day mode shows the seven days ending on the chosen day (data.window): one day alone would only
// show the IPs scanned that day.
(function () {
  var app = document.getElementById("map-app");
  if (!app) return;
  var $ = function (id) { return document.getElementById(id); };
  var AGENTS = JSON.parse(app.dataset.agents), BY_SLUG = {};
  AGENTS.forEach(function (a) { BY_SLUG[a.slug] = a; });
  // One hue, dim to bright: on a dark page the bright end is the high end.
  var STEPS = [[1, "#3d2c6e"], [5, "#563aa3"], [20, "#7049d4"], [100, "#9166f5"], [500, "#b99aff"], [2000, "#ebe0ff"]];
  var NONE = "#1d2029";
  var form = $("map-filters"), svg = app.querySelector("svg.world"), wrap = $("map-wrap"), tip = $("map-tip");
  var slider = $("map-slider"), strip = $("map-strip"), dayIn = $("map-day"), fromIn = $("map-from"), toIn = $("map-to");
  var shapes = {}, names = {};
  svg.querySelectorAll("[data-cc]").forEach(function (el) {
    (shapes[el.dataset.cc] = shapes[el.dataset.cc] || []).push(el); names[el.dataset.cc] = el.dataset.name;
  });
  var data = null, mode = "day", idx = -1, timer = null, wantDay = null, seq = 0;

  function win() { return data.window || data; }
  function fmt(n) { return n.toLocaleString("en-US"); }
  function label(cc) { return names[cc] || (cc === "??" ? "Unknown" : cc); }
  function fill(n) { var c = NONE; for (var i = 0; i < STEPS.length; i++) if (n >= STEPS[i][0]) c = STEPS[i][1]; return c; }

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
    if (mode === "period") p.set("mode", "period"); else if (data && idx !== Math.max(0, data.days.length - 1 - (win().in_progress ? 1 : 0))) p.set("day", data.days[idx]);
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
    if (p.get("mode") === "period") mode = "period";
    fromIn.value = p.get("from") || ""; toIn.value = p.get("to") || ""; wantDay = p.get("day");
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
        data = j.data;
        var n = data.days.length;
        slider.max = n - 1;
        [dayIn, fromIn, toIn].forEach(function (el) { el.min = data.days[0]; el.max = data.days[n - 1]; });
        if (!fromIn.value) fromIn.value = data.period.from;
        if (!toIn.value) toIn.value = data.period.to;
        $("map-first").textContent = data.days[0]; $("map-last").textContent = data.days[n - 1];
        idx = keep ? nearest(keep) : Math.max(0, n - 1 - (win().in_progress ? 1 : 0));   // open on the last complete day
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
      b.className = mode === "period" ? (d >= data.period.from && d <= data.period.to ? "in" : "") : (i === idx ? "now" : "");
    });
  }
  function legend() {
    var box = $("map-legend"), lead = document.createElement("span");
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

  // ── hover and click on the map ──
  function showTip(ev) {
    var el = ev.target.closest ? ev.target.closest("[data-cc]") : null;
    if (!el || !data) { tip.hidden = true; return; }
    var cc = el.dataset.cc, n = current[cc] || 0;
    tip.textContent = "";
    var head = document.createElement("strong"); head.textContent = label(cc) + " · " + cc; tip.appendChild(head);
    var row = document.createElement("span"), val = document.createElement("b");
    row.appendChild(document.createTextNode(n ? "IPs" : "No host")); val.textContent = n ? fmt(n) + (whole ? " · " + (100 * n / whole).toFixed(1) + "%" : "") : "";
    row.appendChild(val); tip.appendChild(row);
    agentsOf(cc).slice(0, 8).forEach(function (a) {
      var r = document.createElement("span"), dot = document.createElement("i"), b = document.createElement("b"), meta = BY_SLUG[a[0]];
      dot.style.background = meta ? meta.color : "#7b8494"; b.textContent = fmt(a[1]);
      r.appendChild(dot); r.appendChild(document.createTextNode(meta ? meta.name : a[0])); r.appendChild(b); tip.appendChild(r);
    });
    tip.hidden = false;
    var box = wrap.getBoundingClientRect(), x = ev.clientX - box.left, y = ev.clientY - box.top;
    tip.style.left = (x > box.width * 0.62 ? x - tip.offsetWidth - 14 : x + 14) + "px";
    tip.style.top = Math.max(4, Math.min(box.height - tip.offsetHeight - 4, y + 12)) + "px";
  }
  svg.addEventListener("mousemove", showTip);
  svg.addEventListener("mouseleave", function () { tip.hidden = true; });
  svg.addEventListener("click", function (ev) {
    var el = ev.target.closest("[data-cc]");
    if (el && current[el.dataset.cc]) location.href = hostsUrl(el.dataset.cc);
  });

  // ── controls ──
  function stop() { if (timer) { clearInterval(timer); timer = null; $("map-play").textContent = "▶ Play"; } }
  function go(i) { if (!data) return; idx = Math.max(0, Math.min(data.days.length - 1, i)); render(); }
  function setMode(m, silent) {
    mode = m; stop();
    app.querySelectorAll(".seg button").forEach(function (b) { b.classList.toggle("seg-on", b.dataset.mode === m); });
    $("ctl-day").hidden = m !== "day"; $("ctl-period").hidden = m !== "period"; slider.hidden = m !== "day";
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
  strip.addEventListener("click", function (ev) { if (ev.target.dataset.i && mode === "day") { stop(); go(+ev.target.dataset.i); } });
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

  legend(); restore(); load();
})();
