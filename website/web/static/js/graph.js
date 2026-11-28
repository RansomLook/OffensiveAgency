// Relationship graph: three modes on one drawing surface.
//   graph   : a bounded sub-graph around an entity, grown on demand by batches of related entities
//   path    : the chains of observed relations between two entities
//   compare : the same sub-graph at two dates
// No library: a small force layout on SVG. The filters live in the URL, so a view can be shared and the
// back button returns to the previous one. What the reader loaded by hand is kept by "Save this view".
(function () {
  var app = document.getElementById("graph-app");
  if (!app) return;
  var $ = function (id) { return document.getElementById(id); };
  var NS = "http://www.w3.org/2000/svg";
  var API = app.dataset.api, TAX = JSON.parse(app.dataset.taxonomy), COLORS = JSON.parse(app.dataset.colors), DEF = JSON.parse(app.dataset.defaults);
  var form = $("graph-form"), svg = $("graph-svg"), view = $("graph-view"), gEdges = $("graph-edges"), gNodes = $("graph-nodes");
  var panel = $("graph-panel"), status = $("graph-status"), stateBox = $("graph-state"), partialBox = $("graph-partial"), chips = $("graph-chips");
  var LISTS = ["types", "confidence", "relations"], TEXT = ["country", "asn", "org", "from", "to", "agent"];
  var SIZE = { agent: 13, cluster: 10, service: 9, domain: 7, ip: 6.5, asn: 8, hoster: 8, cert: 7, port: 5.5 };
  var ALWAYS_LABEL = { agent: 1, cluster: 1, service: 1 };
  var STORE = "offensive.agency/graph/investigations/v1", SAVE_VERSION = 1, MAX_SAVED = 30;

  var mode = "graph", center = null, pathEnds = { start: null, end: null };
  var nodes = [], edges = [], byId = {}, edgeById = {}, pos = {}, selected = null, raf = 0, alpha = 0;
  var expansions = {};          // node id -> { cursor, total, remaining, added: [ids], loaded }
  var paths = [], pathOn = -1, lastMeta = null, snapshot = null;
  var tf = { x: 0, y: 0, k: 1 }, fitted = false;
  var loadCtl = null, panelCtl = null;

  // ── small helpers ──
  function shape(type, r) {
    function poly(n, rot) {
      var d = "";
      for (var i = 0; i < n; i++) { var a = rot + i * 2 * Math.PI / n; d += (i ? "L" : "M") + (r * Math.cos(a)).toFixed(2) + "," + (r * Math.sin(a)).toFixed(2); }
      return d + "Z";
    }
    if (type === "domain" || type === "port") return "M" + -r * .85 + "," + -r * .85 + "h" + r * 1.7 + "v" + r * 1.7 + "h" + -r * 1.7 + "Z";
    if (type === "asn" || type === "hoster") return poly(4, 0);
    if (type === "cert") return poly(3, -Math.PI / 2);
    if (type === "cluster") return poly(6, 0);
    if (type === "service") return poly(5, -Math.PI / 2);
    return "M" + r + ",0A" + r + "," + r + " 0 1,1 " + -r + ",0A" + r + "," + r + " 0 1,1 " + r + ",0Z";
  }
  document.querySelectorAll("path[data-shape]").forEach(function (p) { p.setAttribute("d", shape(p.dataset.shape, 6)); });
  function el(tag, attrs, text) {
    var e = document.createElementNS(NS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    return e;
  }
  function h(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function btn(text, fn, cls) { var b = h("button", cls || "btn btn-sm", text); b.type = "button"; b.addEventListener("click", fn); return b; }
  function known(v) { return v === null || v === undefined || v === "" ? "unknown" : v; }
  function num(n) { return Number(n).toLocaleString("en-US"); }
  function enc(id) { return encodeURIComponent(id).replace(/%3A/g, ":"); }
  // every request can be cancelled, and an answer that is not JSON or not 2xx is an error with a readable message
  function getJSON(url, signal) {
    return fetch(url, { headers: { Accept: "application/json" }, signal: signal }).then(function (r) {
      return r.json().catch(function () { throw new Error("The server sent an answer that could not be read."); }).then(function (j) {
        if (!r.ok) throw new Error((j.error || {}).message || "The request failed (" + r.status + ").");
        if (!j || typeof j !== "object" || !("data" in j)) throw new Error("The server sent an answer that could not be read.");
        return j;
      });
    }, function (err) {
      if (err && err.name === "AbortError") throw err;
      throw new Error("The server could not be reached. Check the connection and try again.");
    });
  }

  // ── state <-> URL ──
  function checked(name) {
    var out = [];
    form.querySelectorAll("input[name=" + name + "]:checked").forEach(function (c) { out.push(c.value); });
    return out;
  }
  function allOf(name) { return form.querySelectorAll("input[name=" + name + "]").length; }
  function filters(p) {
    var types = checked("types");
    if (types.slice().sort().join() !== DEF.types.slice().sort().join()) p.set("types", types.join(",") || "agent");
    ["confidence", "relations"].forEach(function (k) {
      var v = checked(k);
      if (v.length && v.length < allOf(k)) p.set(k, v.join(","));
    });
    ["country", "asn", "org", "agent"].forEach(function (k) { var v = form.elements[k].value.trim(); if (v) p.set(k, v); });
    return p;
  }
  function period(p) {
    if (form.elements.scope.checked) p.set("scope", "active");
    ["from", "to"].forEach(function (k) { if (form.elements[k].value) p.set(k, form.elements[k].value); });
    return p;
  }
  function sizing(p) {
    if (form.elements.depth.value !== String(DEF.depth)) p.set("depth", form.elements.depth.value);
    if (form.elements.nodes.value !== String(DEF.nodes)) p.set("nodes", form.elements.nodes.value);
    return p;
  }
  // what the API of the current mode is asked
  function apiQuery() {
    var p = new URLSearchParams();
    if (mode === "path") {
      p.set("start", pathEnds.start.id); p.set("end", pathEnds.end.id);
      p.set("max_hops", form.elements.max_hops.value); p.set("max_paths", form.elements.max_paths.value);
      p.set("through", checked("through").join(",") || "ip");
      if (form.elements.no_correlation.checked) p.set("exclude_confidence", "correlation,unknown");
      ["confidence", "relations"].forEach(function (k) { var v = checked(k); if (v.length && v.length < allOf(k)) p.set(k, v.join(",")); });
      return period(p);
    }
    if (center) p.set("center", center);
    sizing(p);
    if (mode === "compare") {
      p.set("at_a", form.elements.at_a.value);
      if (form.elements.at_b.value) p.set("at_b", form.elements.at_b.value);
      p.set("window", form.elements.window.value);
      return filters(p);
    }
    return period(filters(p));
  }
  // what the address bar keeps: the same, plus the mode
  function pageQuery() {
    var p = new URLSearchParams();
    if (mode !== "graph") p.set("mode", mode);
    if (mode === "path") {
      if (pathEnds.start) p.set("start", pathEnds.start.id);
      if (pathEnds.end) p.set("end", pathEnds.end.id);
      if (form.elements.max_hops.value !== String(DEF.limits.hops)) p.set("max_hops", form.elements.max_hops.value);
      if (form.elements.max_paths.value !== String(DEF.limits.paths)) p.set("max_paths", form.elements.max_paths.value);
      var th = checked("through");
      if (th.slice().sort().join() !== DEF.through.slice().sort().join()) p.set("through", th.join(","));
      if (form.elements.no_correlation.checked) p.set("no_correlation", "1");
      ["confidence", "relations"].forEach(function (k) { var v = checked(k); if (v.length && v.length < allOf(k)) p.set(k, v.join(",")); });
      return period(p);
    }
    if (center) p.set("center", center);
    sizing(p);
    if (mode === "compare") {
      ["at_a", "at_b"].forEach(function (k) { if (form.elements[k].value) p.set(k, form.elements[k].value); });
      if (form.elements.window.value !== String(DEF.limits.window)) p.set("window", form.elements.window.value);
      return filters(p);
    }
    return period(filters(p));
  }
  function restore(p) {
    p = p || new URLSearchParams(location.search);
    mode = ["path", "compare"].indexOf(p.get("mode")) >= 0 ? p.get("mode") : "graph";
    center = p.get("center");
    form.elements.depth.value = p.get("depth") || DEF.depth;
    form.elements.nodes.value = p.get("nodes") || DEF.nodes;
    if (!form.elements.nodes.value) form.elements.nodes.value = DEF.nodes;
    var types = p.get("types") ? p.get("types").split(",") : DEF.types;
    form.querySelectorAll("input[name=types]").forEach(function (c) { c.checked = types.indexOf(c.value) >= 0; });
    ["confidence", "relations"].forEach(function (k) {
      var v = p.get(k) ? p.get(k).split(",") : null;
      form.querySelectorAll("input[name=" + k + "]").forEach(function (c) { c.checked = !v || v.indexOf(c.value) >= 0; });
    });
    form.elements.scope.checked = p.get("scope") === "active";
    TEXT.forEach(function (k) { form.elements[k].value = p.get(k) || ""; });
    form.elements.max_hops.value = p.get("max_hops") || DEF.limits.hops;
    form.elements.max_paths.value = p.get("max_paths") || DEF.limits.paths;
    var th = p.get("through") ? p.get("through").split(",") : DEF.through;
    form.querySelectorAll("input[name=through]").forEach(function (c) { c.checked = th.indexOf(c.value) >= 0; });
    form.elements.no_correlation.checked = p.get("no_correlation") === "1";
    form.elements.at_a.value = p.get("at_a") || "";
    form.elements.at_b.value = p.get("at_b") || "";
    form.elements.window.value = p.get("window") || DEF.limits.window;
    ["start", "end"].forEach(function (k) {
      var id = p.get(k);
      pathEnds[k] = id ? { id: id, label: id.slice(id.indexOf(":") + 1), type: id.split(":")[0] } : null;
      $("graph-" + k).value = pathEnds[k] ? pathEnds[k].label : "";
    });
    showMode();
  }
  function showMode() {
    form.querySelectorAll("[data-mode]").forEach(function (b) { var on = b.dataset.mode === mode; b.classList.toggle("seg-on", on); b.setAttribute("aria-pressed", on); });
    $("graph-path-row").hidden = mode !== "path";
    $("graph-compare-row").hidden = mode !== "compare";
    $("graph-search-main").hidden = mode === "path";
    app.querySelectorAll("[data-only]").forEach(function (e) { e.hidden = e.dataset.only.split(" ").indexOf(mode) < 0; });
    ["depth", "nodes"].forEach(function (k) { form.elements[k].closest("label").hidden = mode === "path"; });
    form.querySelector("[aria-label='Entity types shown']").hidden = mode === "path";
    ["agent", "country", "asn", "org"].forEach(function (k) { form.elements[k].hidden = mode === "path"; });
    $("graph-legend-compare").hidden = mode !== "compare";
    app.dataset.mode = mode;
  }
  function links(q) {
    var base = mode === "path" ? API + "/paths" : mode === "compare" ? API + "/diff" : API;
    $("graph-json").href = base + (q ? "?" + q : "");
    ["csv", "graphml"].forEach(function (f) { $("graph-" + f).href = API + "/export?format=" + f + (q && mode === "graph" ? "&" + q : ""); });
  }

  // ── active filters, shown as removable chips ──
  function drawChips() {
    chips.textContent = "";
    function chip(text, undo) {
      var c = h("span", "graph-chip"), x = h("button", "", "×");
      c.appendChild(document.createTextNode(text)); x.type = "button"; x.setAttribute("aria-label", "Remove the filter " + text);
      x.addEventListener("click", function () { undo(); load(true); });
      c.appendChild(x); chips.appendChild(c);
    }
    if (mode !== "path") {
      var types = checked("types");
      if (types.slice().sort().join() !== DEF.types.slice().sort().join()) {
        chip("shown: " + types.map(function (k) { return TAX.entities[k].label; }).join(", "), function () {
          form.querySelectorAll("input[name=types]").forEach(function (c) { c.checked = DEF.types.indexOf(c.value) >= 0; });
        });
      }
      [["agent", "agent"], ["country", "country"], ["asn", "ASN"], ["org", "hoster"]].forEach(function (k) {
        if (form.elements[k[0]].value.trim()) chip(k[1] + ": " + form.elements[k[0]].value.trim(), function () { form.elements[k[0]].value = ""; });
      });
    }
    [["confidence", "qualification"], ["relations", "relations"]].forEach(function (k) {
      var v = checked(k[0]);
      if (v.length && v.length < allOf(k[0])) {
        chip(k[1] + ": " + v.map(function (x) { return k[0] === "relations" ? TAX.relations[x].label : x; }).join(", "), function () {
          form.querySelectorAll("input[name=" + k[0] + "]").forEach(function (c) { c.checked = true; });
        });
      }
    });
    if (mode !== "compare") {
      if (form.elements.scope.checked) chip("last 7 days only", function () { form.elements.scope.checked = false; });
      if (form.elements.from.value) chip("from " + form.elements.from.value, function () { form.elements.from.value = ""; });
      if (form.elements.to.value) chip("to " + form.elements.to.value, function () { form.elements.to.value = ""; });
    }
    if (!chips.childNodes.length) chips.appendChild(h("span", "muted", "No filter: default view."));
  }

  // ── states of the drawing surface ──
  function state(kind, text, retry) {
    stateBox.textContent = "";
    stateBox.hidden = !kind;
    stateBox.className = "graph-state" + (kind ? " graph-state-" + kind : "");
    if (!kind) return;
    stateBox.appendChild(h("p", "", text));
    if (retry) stateBox.appendChild(btn("Try again", retry));
  }
  function partial(text) { partialBox.hidden = !text; partialBox.textContent = text || ""; }
  function clearGraph() { nodes = []; edges = []; byId = {}; edgeById = {}; paths = []; pathOn = -1; expansions = {}; draw(); }

  // ── data ──
  function load(push) {
    if (loadCtl) loadCtl.abort();
    if (panelCtl) panelCtl.abort();
    loadCtl = new AbortController();
    var ctl = loadCtl, replay = mode === "graph" ? expansions : {};
    snapshot = null;
    var pq = pageQuery().toString();
    if (push) history.pushState(null, "", location.pathname + (pq ? "?" + pq : ""));
    drawChips();
    showMode();
    partial("");
    if (mode === "path" && !(pathEnds.start && pathEnds.end)) {
      links(""); clearGraph(); status.textContent = "Path between two entities";
      state("empty", "Pick the two entities above, then “Find paths”."); pathPanel(null); return;
    }
    if (mode === "compare" && !form.elements.at_a.value) {
      links(""); clearGraph(); status.textContent = "Comparison of two dates";
      state("empty", "Pick the first date above. The second defaults to the most recent day (" + DEF.ref_day + ")."); overview(); return;
    }
    var q = apiQuery().toString(), url = (mode === "path" ? API + "/paths" : mode === "compare" ? API + "/diff" : API) + (q ? "?" + q : "");
    links(q);
    status.textContent = "Loading…";
    state(nodes.length ? "" : "loading", "Loading…");
    app.classList.add("graph-loading");
    getJSON(url, ctl.signal).then(function (body) {
      if (ctl.signal.aborted) return;
      app.classList.remove("graph-loading");
      state("");
      expansions = {};
      if (mode === "path") showPaths(body); else show(body, replay);
    }).catch(function (err) {
      if (err.name === "AbortError") return;
      app.classList.remove("graph-loading");
      status.textContent = "Not loaded";
      if (!nodes.length) state("error", err.message, function () { load(false); });
      else partial("This view could not be refreshed: " + err.message + " What is drawn is the previous answer.");
    });
  }
  function place0(old) {
    var w = svg.clientWidth || 900, hgt = svg.clientHeight || 560;
    nodes.forEach(function (n, i) {
      if (pos[n.id]) return;
      if (old && old[n.id]) { pos[n.id] = old[n.id]; return; }
      var near = null;
      n.links_.some(function (e) { var o = e.a === n ? e.b : e.a; if (pos[o.id]) { near = pos[o.id]; return true; } return false; });
      var a = i * 2.399963, r = near ? 46 : 30 + 9 * Math.sqrt(i);
      pos[n.id] = { x: (near ? near.x : w / 2) + r * Math.cos(a), y: (near ? near.y : hgt / 2) + r * Math.sin(a), vx: 0, vy: 0 };
    });
  }
  // put entities and relations in the drawing, once each: returns what was new
  function merge(ns, es) {
    var added = [], present = 0;
    ns.forEach(function (n) {
      if (byId[n.id]) { present++; if (n.available != null) byId[n.id].available = n.available; return; }
      n.links_ = []; byId[n.id] = n; nodes.push(n); added.push(n.id);
    });
    es.forEach(function (e) {
      if (edgeById[e.id] || !byId[e.source] || !byId[e.target]) return;
      e.a = byId[e.source]; e.b = byId[e.target]; e.a.links_.push(e); e.b.links_.push(e);
      edgeById[e.id] = e; edges.push(e);
    });
    return { added: added, present: present };
  }
  function recount() {
    nodes.forEach(function (n) {
      n.shown = n.links_.length;
      n.hidden = n.available == null ? null : Math.max(n.available - n.shown, 0);
    });
  }
  function show(body, replay) {
    var d = body.data, m = body.meta, old = pos;
    nodes = []; edges = []; byId = {}; edgeById = {}; pos = {}; paths = []; pathOn = -1; lastMeta = m;
    merge(d.nodes, d.edges);
    place0(old);
    var w = svg.clientWidth || 900, hgt = svg.clientHeight || 560;
    if (d.center && pos[d.center] && !old[d.center]) { pos[d.center].x = w / 2; pos[d.center].y = hgt / 2; }
    recount();
    if (selected && !byId[selected.id] && !edgeById[selected.id]) selected = null;
    draw(); summary();
    fitted = false; start(1);
    if (!nodes.length) state("empty", "No entity matches these filters.");
    // in a comparison the first thing to read is what changed, not the centre
    if (selected) select(selected.kind, selected.id); else if (mode === "graph" && d.center && byId[d.center]) select("node", d.center); else overview();
    // what the reader had loaded by hand comes back with the new filters
    Object.keys(replay || {}).forEach(function (id) { if (byId[id] && replay[id].loaded) expand(id, replay[id].loaded, replay[id].opts, true); });
  }
  function summary() {
    var m = lastMeta || {}, txt = num(nodes.length) + " entities, " + num(edges.length) + " relations";
    var left = nodes.reduce(function (s, n) { return s + (n.hidden || 0); }, 0);
    if (mode === "compare" && m.counts) {
      txt += " · " + m.at_a + " against " + m.at_b + ": " + num(m.counts.relationships_appeared) + " appeared, " + num(m.counts.relationships_not_observed)
        + " not observed, " + num(m.counts.relationships_both) + " at both";
    } else if (mode === "graph" && !center) txt += " · overview: the agents and the addresses running two of them or more";
    status.textContent = txt;
    var why = [];
    if (snapshot) why.push("Saved view of " + snapshot.saved_at.slice(0, 10) + ", data of " + known(snapshot.data_day) + ": not refreshed.");
    if (m.truncated) why.push("Limited to " + m.node_limit + " entities, the most connected first.");
    if (left) why.push(num(left) + " relations of the entities drawn are not loaded.");
    if (mode === "compare" && m.before_history) why.push("The first window starts before the history of the tracker (" + m.history_starts + "): a relation can look as if it appeared only because nothing was collected before.");
    partial(why.length ? "Partial view. " + why.join(" ") : "");
  }

  // ── drawing ──
  function colorOf(n) { return n.type === "agent" ? (COLORS[n.id.slice(6)] || "") : ""; }
  function drawEdge(e) {
    var g = el("g", { "class": "g-edge" + (e.status ? " st-" + e.status : ""), "data-id": e.id });
    e.line = el("line", { "class": "edge edge-" + e.confidence + (e.active ? "" : " edge-old") + (e.status ? " st-" + e.status : "") });
    e.hit = el("line", { "class": "edge-hit" });
    g.appendChild(e.line); g.appendChild(e.hit);
    if (e.status && e.status !== "both") { e.mark = el("text", { "class": "st-mark st-mark-" + e.status, "text-anchor": "middle" }, e.status === "appeared" ? "+" : "−"); g.appendChild(e.mark); }
    g.appendChild(el("title", {}, e.a.label + " " + e.label + " " + e.b.label + " (" + e.confidence + (e.status ? ", " + e.status.replace("_", " ") : "") + ")"));
    g.addEventListener("click", function (ev) { ev.stopPropagation(); select("edge", e.id); });
    e.g = g; gEdges.appendChild(g);
  }
  function drawNode(n) {
    var r = SIZE[n.type] || 6;
    var g = el("g", { "class": "g-node node-" + n.type + (n.active ? "" : " node-old") + (n.id === center && mode !== "path" ? " node-center" : "") + (n.status ? " st-" + n.status : ""),
      tabindex: "0", role: "button", "aria-label": TAX.entities[n.type].label + " " + n.label });
    var p = el("path", { d: shape(n.type, r), "class": "shape shape-" + n.type });
    var c = colorOf(n);
    if (c) p.style.fill = c;
    g.appendChild(p);
    if (!n.active) g.appendChild(el("circle", { r: r + 3.5, "class": "node-ring-old" }));  // old, without relying on colour
    n.text = el("text", { x: r + 4, y: 4, "class": "node-label" }, n.label.length > 34 ? n.label.slice(0, 32) + "…" : n.label);
    g.appendChild(n.text);
    n.plus = el("text", { x: -r - 3, y: -r - 2, "class": "node-plus", "text-anchor": "end" }, "");
    g.appendChild(n.plus);
    if (n.status && n.status !== "both") g.appendChild(el("text", { x: 0, y: r + 13, "class": "st-mark st-mark-" + n.status, "text-anchor": "middle" }, n.status === "appeared" ? "+" : "−"));
    n.tip = el("title", {}, ""); g.appendChild(n.tip);
    drag(g, n);
    g.addEventListener("dblclick", function (ev) { ev.stopPropagation(); if (mode !== "path") recenter(n.id); });
    g.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); select("node", n.id); }
      else if (ev.key === "c" && mode !== "path") recenter(n.id);
      else if (ev.key === "e" && mode === "graph") { select("node", n.id); expand(n.id); }
    });
    n.g = g; gNodes.appendChild(g);
  }
  function badges() {
    nodes.forEach(function (n) {
      n.plus.textContent = n.hidden > 0 ? "+" + num(n.hidden) : "";
      n.tip.textContent = TAX.entities[n.type].label + ": " + n.label + (n.hidden > 0 ? " (" + num(n.hidden) + " relations not loaded)" : "") + (n.active ? "" : " (not seen in the last 7 days)");
    });
  }
  function draw() {
    gEdges.textContent = ""; gNodes.textContent = "";
    edges.forEach(drawEdge); nodes.forEach(drawNode);
    badges(); labels(); place();
  }
  function labels() {
    var few = nodes.length <= 60, zoomed = tf.k >= 1.5, near = {};
    if (selected && selected.kind === "node" && byId[selected.id]) {
      near[selected.id] = 1;
      byId[selected.id].links_.forEach(function (e) { near[e.source] = 1; near[e.target] = 1; });
    }
    if (pathOn >= 0 && paths[pathOn]) paths[pathOn].entities.forEach(function (n) { near[n.id] = 1; });
    nodes.forEach(function (n) { n.text.style.display = (few || zoomed || ALWAYS_LABEL[n.type] || near[n.id] || n.id === center) ? "" : "none"; });
  }
  function place() {
    nodes.forEach(function (n) { var p = pos[n.id]; n.g.setAttribute("transform", "translate(" + p.x.toFixed(1) + "," + p.y.toFixed(1) + ")"); });
    edges.forEach(function (e) {
      var a = pos[e.source], b = pos[e.target];
      [e.line, e.hit].forEach(function (l) { l.setAttribute("x1", a.x.toFixed(1)); l.setAttribute("y1", a.y.toFixed(1)); l.setAttribute("x2", b.x.toFixed(1)); l.setAttribute("y2", b.y.toFixed(1)); });
      if (e.mark) { e.mark.setAttribute("x", ((a.x + b.x) / 2).toFixed(1)); e.mark.setAttribute("y", ((a.y + b.y) / 2 + 4).toFixed(1)); }
    });
  }
  function apply() { view.setAttribute("transform", "translate(" + tf.x.toFixed(1) + "," + tf.y.toFixed(1) + ") scale(" + tf.k.toFixed(3) + ")"); }

  // ── layout: repulsion between every pair, springs on the links, a weak pull to the middle ──
  function tick() {
    var n = nodes.length, i, j, a, b, dx, dy, d2, f, w = svg.clientWidth || 900, hgt = svg.clientHeight || 560;
    var rep = n > 300 ? 500 : 900, len = n > 300 ? 34 : 52;
    for (i = 0; i < n; i++) {
      a = pos[nodes[i].id];
      for (j = i + 1; j < n; j++) {
        b = pos[nodes[j].id];
        dx = a.x - b.x; dy = a.y - b.y; d2 = dx * dx + dy * dy;
        if (d2 < 1) { dx = Math.random() - .5; dy = Math.random() - .5; d2 = 1; }
        if (d2 > 90000) continue;
        f = rep * alpha / d2;
        a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
      }
      a.vx += (w / 2 - a.x) * .012 * alpha; a.vy += (hgt / 2 - a.y) * .012 * alpha;
    }
    edges.forEach(function (e) {
      var p = pos[e.source], q = pos[e.target], ex = q.x - p.x, ey = q.y - p.y, d = Math.sqrt(ex * ex + ey * ey) || 1;
      // a hub with hundreds of links must not collapse on itself: its springs are weaker
      var k = .09 * alpha / Math.max(1, Math.sqrt(Math.min(e.a.links_.length, e.b.links_.length))), m = (d - len) / d * k;
      p.vx += ex * m; p.vy += ey * m; q.vx -= ex * m; q.vy -= ey * m;
    });
    nodes.forEach(function (nd) {
      var p = pos[nd.id];
      if (p.fixed) { p.vx = p.vy = 0; return; }
      p.vx *= .82; p.vy *= .82;
      var v = Math.sqrt(p.vx * p.vx + p.vy * p.vy);
      if (v > 28) { p.vx *= 28 / v; p.vy *= 28 / v; }
      p.x += p.vx; p.y += p.vy;
    });
  }
  // the layout runs a little each frame, so the page never freezes; a = how much the nodes may still move
  function start(a) {
    alpha = Math.max(alpha, a);
    if (raf) return;
    var still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    function frame() {
      var t0 = performance.now(), budget = still ? 40 : 10;
      while (alpha > .02 && performance.now() - t0 < budget) { tick(); alpha *= .985; }
      place();
      if (!fitted && alpha < .35) { fit(); fitted = true; }
      if (alpha > .02) raf = requestAnimationFrame(frame); else { raf = 0; if (!fitted) { fit(); fitted = true; } }
    }
    raf = requestAnimationFrame(frame);
  }
  function bounds() {
    var x0 = 1e9, y0 = 1e9, x1 = -1e9, y1 = -1e9;
    nodes.forEach(function (n) { var p = pos[n.id]; x0 = Math.min(x0, p.x); y0 = Math.min(y0, p.y); x1 = Math.max(x1, p.x); y1 = Math.max(y1, p.y); });
    return [x0, y0, x1, y1];
  }
  function fit() {
    if (!nodes.length) return;
    var b = bounds(), w = svg.clientWidth || 900, hgt = svg.clientHeight || 560;
    // room for the labels, which are drawn to the right of their node
    var k = Math.min(1.35, Math.min((w - 260) / Math.max(b[2] - b[0], 60), (hgt - 90) / Math.max(b[3] - b[1], 60)));
    k = Math.max(k, .08);
    tf = { k: k, x: (w - 120) / 2 - k * (b[0] + b[2]) / 2, y: hgt / 2 - k * (b[1] + b[3]) / 2 };
    apply(); labels();
  }

  // ── pointer: pan, zoom, drag ──
  function point(ev) { var box = svg.getBoundingClientRect(); return { x: ev.clientX - box.left, y: ev.clientY - box.top }; }
  function zoom(f, at) {
    var k = Math.max(.08, Math.min(8, tf.k * f));
    at = at || { x: (svg.clientWidth || 900) / 2, y: (svg.clientHeight || 560) / 2 };
    tf.x = at.x - (at.x - tf.x) * k / tf.k; tf.y = at.y - (at.y - tf.y) * k / tf.k; tf.k = k;
    apply(); labels();
  }
  svg.addEventListener("wheel", function (ev) { ev.preventDefault(); zoom(ev.deltaY < 0 ? 1.15 : 1 / 1.15, point(ev)); }, { passive: false });
  var pan = null;
  svg.addEventListener("pointerdown", function (ev) {
    if (ev.target.closest(".g-node") || ev.target.closest(".g-edge")) return;
    pan = { x: ev.clientX, y: ev.clientY, tx: tf.x, ty: tf.y, moved: false };
    svg.setPointerCapture(ev.pointerId);
  });
  svg.addEventListener("pointermove", function (ev) {
    if (!pan) return;
    if (Math.abs(ev.clientX - pan.x) + Math.abs(ev.clientY - pan.y) > 3) pan.moved = true;
    tf.x = pan.tx + ev.clientX - pan.x; tf.y = pan.ty + ev.clientY - pan.y; apply();
  });
  svg.addEventListener("pointerup", function () { if (pan && !pan.moved) select(null); pan = null; });
  svg.addEventListener("pointercancel", function () { pan = null; });
  function drag(g, n) {
    var d = null;
    g.addEventListener("pointerdown", function (ev) {
      ev.stopPropagation();
      d = { x: ev.clientX, y: ev.clientY, px: pos[n.id].x, py: pos[n.id].y, moved: false };
      g.setPointerCapture(ev.pointerId);
    });
    g.addEventListener("pointermove", function (ev) {
      if (!d) return;
      if (Math.abs(ev.clientX - d.x) + Math.abs(ev.clientY - d.y) > 3) d.moved = true;
      if (!d.moved) return;
      var p = pos[n.id];
      p.x = d.px + (ev.clientX - d.x) / tf.k; p.y = d.py + (ev.clientY - d.y) / tf.k; p.fixed = true;
      start(.25);
    });
    g.addEventListener("pointerup", function () { if (d && !d.moved) select("node", n.id); d = null; });
    g.addEventListener("pointercancel", function () { d = null; });
  }
  $("graph-zoom-in").addEventListener("click", function () { zoom(1.3); });
  $("graph-zoom-out").addEventListener("click", function () { zoom(1 / 1.3); });
  $("graph-fit").addEventListener("click", fit);
  $("graph-relayout").addEventListener("click", function () {
    nodes.forEach(function (n) { pos[n.id].fixed = false; });
    fitted = false; start(1);
  });
  var layoutBox = $("graph-layout"), fullBtn = $("graph-full");
  fullBtn.addEventListener("click", function () {
    if (document.fullscreenElement) document.exitFullscreen(); else if (layoutBox.requestFullscreen) layoutBox.requestFullscreen().catch(function () {});
  });
  document.addEventListener("fullscreenchange", function () {
    var on = document.fullscreenElement === layoutBox;
    fullBtn.textContent = on ? "Exit full screen" : "Full screen"; fullBtn.setAttribute("aria-pressed", on);
    setTimeout(fit, 60);
  });

  // ── selection and detail panel ──
  function highlight() {
    var on = null;
    if (selected && selected.kind === "node" && byId[selected.id]) {
      on = {}; on[selected.id] = 1;
      byId[selected.id].links_.forEach(function (e) { on[e.source] = 1; on[e.target] = 1; on[e.id] = 1; });
    } else if (selected && selected.kind === "edge" && edgeById[selected.id]) {
      var e = edgeById[selected.id]; on = {}; on[e.id] = 1; on[e.source] = 1; on[e.target] = 1;
    } else if (pathOn >= 0 && paths[pathOn]) {
      on = {};
      paths[pathOn].entities.forEach(function (n) { on[n.id] = 1; });
      paths[pathOn].relationships.forEach(function (r) { on[r.id] = 1; });
    }
    nodes.forEach(function (n) { n.g.classList.toggle("dim", !!on && !on[n.id]); n.g.classList.toggle("sel", !!selected && selected.id === n.id); });
    edges.forEach(function (e) {
      e.g.classList.toggle("dim", !!on && !on[e.id]); e.g.classList.toggle("sel", !!selected && selected.id === e.id);
      e.g.classList.toggle("on-path", pathOn >= 0 && !!paths[pathOn] && paths[pathOn].relationships.some(function (r) { return r.id === e.id; }));
    });
    labels();
  }
  function select(kind, id) {
    if (panelCtl) panelCtl.abort();
    selected = kind ? { kind: kind, id: id } : null;
    highlight();
    if (!kind) { if (mode === "path") pathPanel(lastMeta); else overview(); return; }
    if (kind === "node") nodePanel(byId[id]); else edgePanel(edgeById[id]);
  }
  function recenter(id) { mode = mode === "path" ? "graph" : mode; center = id; selected = { kind: "node", id: id }; expansions = {}; load(true); }
  function head(title, sub) {
    panel.textContent = "";
    panel.appendChild(h("h2", "", title));
    if (sub) panel.appendChild(h("p", "graph-title mono-val", sub));
  }
  function kv(rows) {
    var dl = h("dl", "kv");
    rows.forEach(function (r) {
      if (r[1] === undefined) return;
      dl.appendChild(h("dt", "", r[0]));
      var dd = h("dd", r[2] || "");
      if (r[1] instanceof Node) dd.appendChild(r[1]); else { dd.textContent = known(r[1]); if (known(r[1]) === "unknown") dd.className = "muted"; }
      dl.appendChild(dd);
    });
    return dl;
  }
  function pill(text, cls) { return h("span", "pill " + (cls || ""), text); }
  function confPill(c) { return pill(c, c === "confirmed" ? "pill-ok" : c === "probable" ? "pill-probable" : c === "correlation" ? "pill-cluster" : ""); }
  function span(o) {
    if (!o.first_seen && !o.last_seen) return "dates unknown";
    return known(o.first_seen) + " → " + known(o.last_seen) + (o.active ? "" : " (not seen in the last 7 days)");
  }
  function entityLink(n) {
    var a = h("a", "graph-ent", n.label);
    a.href = "?center=" + enc(n.id);
    a.title = TAX.entities[n.type].label + ": select it" + (byId[n.id] ? "" : " (centres the graph on it)");
    a.addEventListener("click", function (ev) { ev.preventDefault(); if (byId[n.id]) select("node", n.id); else recenter(n.id); });
    return a;
  }
  function section(title) { panel.appendChild(h("h3", "", title)); }
  function overview() {
    head("Details");
    panel.appendChild(h("p", "muted", "Nothing selected. Click a node or a link."));
    var counts = {};
    nodes.forEach(function (n) { counts[n.type] = (counts[n.type] || 0) + 1; });
    var rows = Object.keys(TAX.entities).filter(function (k) { return counts[k]; }).map(function (k) { return [TAX.entities[k].label, num(counts[k])]; });
    if (rows.length) { section("In this view"); panel.appendChild(kv(rows)); }
    if (mode === "compare" && lastMeta && lastMeta.counts) {
      var c = lastMeta.counts;
      section("Between " + lastMeta.at_a + " and " + lastMeta.at_b);
      panel.appendChild(kv([["Relations at both dates", num(c.relationships_both)], ["Relations that appeared", num(c.relationships_appeared)],
        ["Relations not observed at the second", num(c.relationships_not_observed)], ["Entities that appeared", num(c.entities_appeared)],
        ["Entities not observed at the second", num(c.entities_not_observed)],
        ["Windows", lastMeta.window_a.from + " → " + lastMeta.window_a.to + " and " + lastMeta.window_b.from + " → " + lastMeta.window_b.to]]));
      panel.appendChild(h("p", "note", "Not observed means that no scan recorded it in the window. It is not a proof of removal."));
      panel.appendChild(h("p", "muted", lastMeta.metadata_changes_note));
      ["appeared", "not_observed"].forEach(function (st) {
        var list = edges.filter(function (e) { return e.status === st; });
        if (!list.length) return;
        section((st === "appeared" ? "Appeared" : "Not observed at the second date") + " · " + list.length);
        var ul = h("ul", "graph-list");
        list.slice(0, 40).forEach(function (e) { ul.appendChild(relItem(e, e.b.type === "ip" || e.a.id === center ? e.b : e.a)); });
        if (list.length > 40) ul.appendChild(h("li", "muted", "… " + (list.length - 40) + " more in this view"));
        panel.appendChild(ul);
      });
      return;
    }
    var top = nodes.slice().sort(function (a, b) { return b.relations - a.relations; }).slice(0, 12);
    if (top.length) {
      section("Most connected");
      var ul = h("ul", "graph-list");
      top.forEach(function (n) { var li = h("li"); li.appendChild(entityLink(n)); li.appendChild(h("span", "muted", " " + TAX.entities[n.type].label.toLowerCase() + ", " + num(n.relations) + " relations")); ul.appendChild(li); });
      panel.appendChild(ul);
    }
  }
  function relItem(e, o) {
    var li = h("li");
    li.appendChild(entityLink(o)); li.appendChild(document.createTextNode(" ")); li.appendChild(confPill(e.confidence));
    if (e.status && e.status !== "both") li.appendChild(pill(e.status === "appeared" ? "+ appeared" : "− not observed", "st-pill-" + e.status));
    var why = btn(span(e), function () { select("edge", e.id); }, "graph-why"); why.title = "Why this link";
    li.appendChild(why);
    return li;
  }
  function nodePanel(n) {
    if (!n) return;
    head(TAX.entities[n.type].label, n.label);
    var p = n.properties || {};
    section("Identity");
    var rows = [["Identifier", n.id, "mono-val"]];
    if (n.type === "ip") {
      rows.push(["Country", p.country], ["ASN", p.asn, "mono-val"], ["Hoster", p.hoster], ["Network type", p.network_kind]);
      rows.push(["Reverse DNS", (p.reverse_dns || []).join(", ") || null, "mono-val"]);
      if ((p.c2 || []).length) rows.push(["C2 on the same address", p.c2.join(", ")]);
    } else if (n.type === "agent") {
      rows.push(["Hosts, last 7 days", p.hosts_active], ["Hosts, whole history", p.hosts_total], ["Default port", p.default_port]);
    } else if (n.type === "domain") {
      rows.push(["Behind a CDN", p.behind_cdn === undefined ? null : (p.behind_cdn ? "yes" : "no")]);
    } else if (n.type === "asn") {
      rows.push(["Hoster", p.hoster]);
    } else if (n.type === "cert") {
      rows.push(["Subject CN", p.subject_cn, "mono-val"], ["Issuer CN", p.issuer_cn, "mono-val"], ["Fingerprint (MD5)", p.fingerprint_md5, "mono-val"]);
    } else if (n.type === "cluster") {
      rows.push(["Variant of", p.agent]);
    }
    if (n.status) rows.push(["In the comparison", n.status === "both" ? "at both dates" : n.status === "appeared" ? "appeared" : "not observed at the second date"]);
    panel.appendChild(kv(rows));
    if (n.type === "agent" && p.summary) panel.appendChild(h("p", "muted", p.summary));
    section("Observation");
    var srcs = {};
    n.links_.forEach(function (e) { e.sources.forEach(function (x) { srcs[x] = 1; }); });
    panel.appendChild(kv([["First observed", n.first_seen, "mono-val"], ["Last observed", n.last_seen ? n.last_seen + (n.active ? "" : " (not seen in the last 7 days)") : null, "mono-val"],
      ["Sources, in this view", Object.keys(srcs).sort().join(", ") || null]]));
    var act = h("div", "graph-actions");
    if (n.id !== center && mode !== "path") act.appendChild(btn("Centre the graph here", function () { recenter(n.id); }));
    if (n.links.html) { var a = h("a", "btn btn-sm", "Open its page"); a.href = n.links.html; act.appendChild(a); }
    act.appendChild(btn("History", function () { historyPanel(n); }));
    var j = h("a", "btn btn-sm", "JSON"); j.href = n.links.self; act.appendChild(j);
    act.appendChild(btn("Path from here", function () { setEnd("start", n); }));
    act.appendChild(btn("Path to here", function () { setEnd("end", n); }));
    panel.appendChild(act);
    section("Relations");
    var total = n.available == null ? n.relations : n.available;
    panel.appendChild(kv([["With the current filters", num(total)], ["Drawn", num(n.links_.length)],
      ["Not loaded", n.hidden == null ? null : num(n.hidden)], ["All filters off", num(n.relations)]]));
    if (mode === "graph" && !snapshot) expandBox(n);
    else if (n.hidden > 0) panel.appendChild(h("p", "muted", snapshot ? "Saved view: reload it live to explore further." : "Switch to the Graph mode to load them."));
    var groups = {};
    n.links_.forEach(function (e) { (groups[e.type] = groups[e.type] || []).push(e); });
    Object.keys(TAX.relations).forEach(function (t) {
      if (!groups[t]) return;
      var out = groups[t][0].source === n.id, rel = TAX.relations[t];
      section((out ? "→ " + rel.label + " " + TAX.entities[rel.target].label.toLowerCase() : "← " + TAX.entities[rel.source].label + " " + rel.label + " it") + " · " + groups[t].length);
      var ul = h("ul", "graph-list");
      groups[t].sort(function (a, b) { return (b.last_seen || "").localeCompare(a.last_seen || ""); }).slice(0, 60).forEach(function (e) { ul.appendChild(relItem(e, e.a === n ? e.b : e.a)); });
      if (groups[t].length > 60) ul.appendChild(h("li", "muted", "… " + (groups[t].length - 60) + " more in this view"));
      panel.appendChild(ul);
    });
  }

  // ── expansion on demand ──
  function expandBox(n) {
    var x = expansions[n.id], box = h("div", "graph-expand");
    var relTypes = Object.keys(TAX.relations).filter(function (t) { return TAX.relations[t].source === n.type || TAX.relations[t].target === n.type; });
    var entTypes = {};
    relTypes.forEach(function (t) { entTypes[TAX.relations[t].source === n.type ? TAX.relations[t].target : TAX.relations[t].source] = 1; });
    function group(label, name, values, text, on) {
      var g = h("div", "chips"); g.setAttribute("role", "group"); g.setAttribute("aria-label", label);
      g.appendChild(h("span", "chips-lbl", label));
      values.forEach(function (v) {
        var l = h("label", "chip"), c = h("input"); c.type = "checkbox"; c.name = name; c.value = v; c.checked = on(v);
        l.appendChild(c); l.appendChild(document.createTextNode(text(v))); g.appendChild(l);
      });
      return g;
    }
    var prev = x && x.opts ? x.opts : null, shownRel = checked("relations"), shownTypes = checked("types");
    var rg = group("Relations", "x-rel", relTypes, function (t) { return TAX.relations[t].label; },
      function (t) { return prev ? prev.relations.indexOf(t) >= 0 : shownRel.indexOf(t) >= 0; });
    var eg = group("Entities", "x-type", Object.keys(entTypes), function (t) { return TAX.entities[t].label; },
      function (t) { return prev ? prev.types.indexOf(t) >= 0 : shownTypes.indexOf(t) >= 0; });
    var size = h("select", "input"); size.setAttribute("aria-label", "Entities per batch");
    [10, 25, 50, 100, 200].filter(function (v) { return v <= DEF.limits.max_batch; }).forEach(function (v) {
      var o = h("option", "", v + " per batch"); o.value = v; if (v === (prev ? prev.batch : DEF.limits.batch)) o.selected = true; size.appendChild(o);
    });
    function opts() {
      var o = { relations: [], types: [], batch: +size.value };
      rg.querySelectorAll("input:checked").forEach(function (c) { o.relations.push(c.value); });
      eg.querySelectorAll("input:checked").forEach(function (c) { o.types.push(c.value); });
      return o;
    }
    box.appendChild(rg); box.appendChild(eg);
    var row = h("div", "graph-actions");
    row.appendChild(size);
    var go = btn(x && x.loaded ? "Load the next batch" : "Explore relations", function () {
      var o = opts();
      if (!o.relations.length || !o.types.length) { msg.textContent = "Tick at least one relation and one entity type."; return; }
      // changing what is asked starts a new walk: the cursor of the previous one no longer applies
      if (x && JSON.stringify([x.opts.relations, x.opts.types]) !== JSON.stringify([o.relations, o.types])) { x.cursor = null; x.done = false; }
      expand(n.id, null, o);
    }, "btn btn-sm btn-primary");
    if (x && x.done) { go.disabled = true; go.textContent = "Everything is loaded"; }
    if (x && x.busy) { go.disabled = true; go.textContent = "Loading…"; }
    row.appendChild(go);
    if (x && x.added.length) row.appendChild(btn("Collapse (" + x.added.length + ")", function () { collapse(n.id); }));
    box.appendChild(row);
    var msg = h("p", "graph-expand-msg" + (x && x.error ? " graph-error" : ""), x ? x.message : n.hidden > 0 ? num(n.hidden) + " relations are not loaded." : "Every relation that passes the filters is drawn.");
    msg.setAttribute("role", "status");
    box.appendChild(msg);
    if (x && x.error) box.appendChild(btn("Try again", function () { expand(n.id, null, x.opts); }));
    panel.appendChild(box);
  }
  // Load related entities until one batch of new ones is drawn. The server walks them in a fixed order, and the
  // first ones are often those already on screen: batches that add nothing are passed over, up to MAX_SKIPS requests.
  // `want` > 0 replays an earlier expansion after a filter change.
  var MAX_SKIPS = 8;
  function expand(id, want, o, quiet) {
    var n = byId[id];
    if (!n || mode !== "graph") return;
    var x = expansions[id] = expansions[id] || { cursor: null, added: [], loaded: 0, done: false, message: "", opts: null };
    x.opts = o || x.opts || { relations: checked("relations"), types: Object.keys(TAX.entities), batch: DEF.limits.batch };
    if (want) { x.cursor = null; x.done = false; }
    var goal = want ? Math.min(want, DEF.limits.max_batch) : x.opts.batch, got = 0, present = 0, calls = 0, last = null;
    var base = filters(period(new URLSearchParams()));
    base.set("types", x.opts.types.join(",")); base.set("relations", x.opts.relations.join(","));
    x.error = false; x.busy = true; x.message = "Loading…";
    if (!quiet && selected && selected.id === id) nodePanel(n);
    var ctl = loadCtl;  // a new view cancels the expansions of the previous one
    function done() {
      x.busy = false;
      x.message = num(got) + " added, " + num(present) + " already drawn passed over, " + num(last.remaining) + " left to explore out of " + num(last.total) + "."
        + (x.done ? " Everything that passes these choices is loaded." : " Partial: the rest is not loaded.")
        + (!x.done && got < goal ? " Stopped after " + calls + " requests: load the next batch to go on." : "");
      recount(); badges(); summary(); highlight(); start(.45);
      if (selected && selected.id === id) nodePanel(n);
    }
    function step() {
      var p = new URLSearchParams(base.toString());
      p.set("batch", Math.max(1, Math.min(DEF.limits.max_batch, goal - got)));
      if (x.cursor) p.set("cursor", x.cursor);
      calls++;
      getJSON(n.links.self + "/neighbors?" + p.toString(), ctl ? ctl.signal : undefined).then(function (body) {
        if (!byId[id]) return;
        var m = body.meta, res = merge(body.data.nodes, body.data.edges);
        last = m; got += res.added.length; present += res.present;
        x.added = x.added.concat(res.added); x.loaded += res.added.length; x.cursor = m.next_cursor; x.done = !m.next_cursor;
        place0(null);
        res.added.forEach(function (a) { drawNode(byId[a]); });
        body.data.edges.forEach(function (e) { if (edgeById[e.id] === e) drawEdge(e); });
        if (!x.done && got < goal && calls < MAX_SKIPS) step(); else done();
      }).catch(function (err) {
        if (err.name === "AbortError") return;
        x.busy = false; x.error = true;
        x.message = (got ? num(got) + " added, then the " : "The ") + "relations could not be loaded: " + err.message;
        recount(); badges(); summary();
        if (selected && selected.id === id) nodePanel(n);
      });
    }
    step();
  }
  // remove what an expansion added and nothing else holds
  function collapse(id) {
    var x = expansions[id];
    if (!x) return;
    var drop = {};
    x.added.forEach(function (a) {
      var n = byId[a];
      if (!n || a === center) return;
      var others = n.links_.some(function (e) { var o = e.a === n ? e.b : e.a; return o.id !== id && x.added.indexOf(o.id) < 0; });
      if (!others && !(expansions[a] && expansions[a].added.length)) drop[a] = 1;
    });
    edges = edges.filter(function (e) { if (drop[e.source] || drop[e.target]) { delete edgeById[e.id]; e.g.remove(); return false; } return true; });
    nodes = nodes.filter(function (n) { if (drop[n.id]) { n.g.remove(); delete byId[n.id]; delete pos[n.id]; return false; } return true; });
    nodes.forEach(function (n) { n.links_ = n.links_.filter(function (e) { return edgeById[e.id]; }); });
    delete expansions[id];
    if (selected && !byId[selected.id] && !edgeById[selected.id]) selected = { kind: "node", id: id };
    recount(); badges(); summary(); highlight();
    if (byId[id]) nodePanel(byId[id]);
  }

  // ── relation: the full record is fetched when the link is opened ──
  function edgePanel(e) {
    if (!e) return;
    var rel = TAX.relations[e.type];
    head("Relation", e.a.label + " " + rel.label + " " + e.b.label);
    var src = h("span"), dst = h("span");
    src.appendChild(entityLink(e.a)); dst.appendChild(entityLink(e.b));
    section("Entities");
    panel.appendChild(kv([[TAX.entities[e.a.type].label + " (source)", src], [TAX.entities[e.b.type].label + " (target)", dst]]));
    section("Type and qualification");
    var rows = [["Type", e.type, "mono-val"], ["Qualification", confPill(e.confidence)], ["Meaning", TAX.confidence[e.confidence] || null]];
    if (e.status) rows.push(["In the comparison", e.status === "both" ? "observed at both dates" : e.status === "appeared" ? "appeared" : "not observed at the second date"]);
    panel.appendChild(kv(rows));
    section("Dates and frequency");
    panel.appendChild(kv([["First observed", e.first_seen, "mono-val"], ["Last observed", e.last_seen, "mono-val"],
      ["Days observed", e.observation_count], ["Freshness", (e.freshness || {}).label], ["Sources", e.sources.join(", ") || null], ["Identifier", e.id, "mono-val"]]));
    section("What it means");
    var explain = h("p", "", rel.meaning); panel.appendChild(explain);
    panel.appendChild(h("p", "note", "Limit: " + rel.caveat));
    var more = h("div", ""); panel.appendChild(more);
    var act = h("div", "graph-actions"), j = h("a", "btn btn-sm", "JSON"); j.href = e.links.self; act.appendChild(j); panel.appendChild(act);
    if (snapshot) { evidenceList(more, e.evidence, "Evidence (as saved)"); return; }
    more.appendChild(h("p", "muted", "Loading the evidence…"));
    panelCtl = new AbortController();
    var ctl = panelCtl;
    function fetchIt() {
      getJSON(e.links.self, ctl.signal).then(function (body) {
        if (!selected || selected.id !== e.id) return;
        var d = body.data;
        more.textContent = "";
        explain.textContent = d.explanation;
        more.appendChild(h("h3", "", "How it was established")); more.appendChild(h("p", "", d.method));
        evidenceList(more, d.evidence, "Rule and evidence");
        more.appendChild(h("h3", "", "Observations · " + (d.observation_count == null ? "unknown" : num(d.observation_count))));
        if (d.evidence_note) more.appendChild(h("p", "note", d.evidence_note));
        if (d.observations_note) more.appendChild(h("p", "muted", d.observations_note));
        var ul = h("ul", "graph-list graph-obs");
        d.observations.forEach(function (o, i) {
          var li = h("li"), det = h("details"), sum = h("summary", "", o.observed_at + " · " + o.source_name.join(", "));
          if (i === 0) det.open = d.observations.length === 1;
          det.appendChild(sum);
          var a = null;
          if (o.reference) { a = h("a", "", "record of the address"); a.href = o.reference; }
          det.appendChild(kv([["Observation", o.id, "mono-val"], ["Day (UTC)", o.observed_at, "mono-val"], ["Source", o.source_name.join(", ")],
            ["Source record", o.source_record_id], ["Collected at", o.collected_at], ["Summary", o.summary], ["Record", a || undefined]]));
          li.appendChild(det); ul.appendChild(li);
        });
        more.appendChild(ul);
        more.appendChild(h("h3", "", "Strength, in facts"));
        var f = d.confidence_factors, fr = [];
        Object.keys(f).forEach(function (k) {
          var v = f[k], t = v.value === null || v.value === undefined ? "unknown" : v.value === true ? "yes" : v.value === false ? "no" : String(v.value);
          if (Array.isArray(v.detail) && v.detail.length) t += " (" + v.detail.join(", ") + ")"; else if (typeof v.detail === "string") t += " (" + v.detail + ")";
          fr.push([k.replace(/_/g, " "), t]);
        });
        more.appendChild(kv(fr));
        more.appendChild(h("p", "muted", d.confidence_note));
      }).catch(function (err) {
        if (err.name === "AbortError" || !selected || selected.id !== e.id) return;
        more.textContent = "";
        evidenceList(more, e.evidence, "Evidence (short form)");
        more.appendChild(h("p", "graph-error", "The full record could not be loaded: " + err.message));
        more.appendChild(btn("Try again", function () { more.textContent = ""; more.appendChild(h("p", "muted", "Loading the evidence…")); fetchIt(); }));
      });
    }
    fetchIt();
  }
  function evidenceList(box, list, title) {
    box.appendChild(h("h3", "", title));
    var ul = h("ul", "graph-list");
    (list || []).forEach(function (x) {
      var li = h("li"), d = x.details || {}, parts = [];
      Object.keys(d).forEach(function (k) {
        if (k === "fingerprints" || k === "queries") return;
        parts.push(k.replace(/_/g, " ") + ": " + (Array.isArray(d[k]) ? d[k].join(", ") : typeof d[k] === "object" ? JSON.stringify(d[k]) : d[k]));
      });
      li.appendChild(h("strong", "", x.type.replace(/_/g, " ")));
      li.appendChild(document.createTextNode(parts.length ? " · " + parts.join(" · ") : ""));
      li.appendChild(h("span", "muted", " · " + (x.sources.join(", ") || "source unknown") + (x.observed_at ? ", " + x.observed_at : ", day unknown")));
      (d.queries || []).forEach(function (q) { li.appendChild(h("code", "query trace", q)); });
      if (d.fingerprints) { var f = h("a", "", "fingerprints"); f.href = d.fingerprints; li.appendChild(document.createTextNode(" · ")); li.appendChild(f); }
      if (x.reference) { var a = h("a", "", "record"); a.href = x.reference; li.appendChild(document.createTextNode(" · ")); li.appendChild(a); }
      ul.appendChild(li);
    });
    if (!(list || []).length) ul.appendChild(h("li", "muted", "No evidence recorded."));
    box.appendChild(ul);
  }
  function historyPanel(n) {
    head("History", n.label);
    panel.appendChild(btn("Back to details", function () { nodePanel(n); }));
    var wait = h("p", "muted", "Loading…"); panel.appendChild(wait);
    if (panelCtl) panelCtl.abort();
    panelCtl = new AbortController();
    var ctl = panelCtl;
    (function fetchIt() {
      getJSON(n.links.self + "/history?limit=200", ctl.signal).then(function (body) {
        if (!selected || selected.id !== n.id) return;
        wait.remove();
        var m = body.meta;
        panel.appendChild(h("p", "muted", num(m.total) + " relations since " + known(m.entity.first_seen) + ". A relation that is no longer observed stays listed."
          + (m.undated ? " " + m.undated + " carry no first day." : "")));
        var ul = h("ul", "graph-list graph-history");
        body.data.forEach(function (r) {
          var li = h("li");
          li.appendChild(h("span", "mono-val", known(r.first_seen) + " → " + known(r.last_seen)));
          li.appendChild(document.createTextNode(" " + TAX.relations[r.type].label + " "));
          li.appendChild(byId[r.entity.id] ? entityLink(byId[r.entity.id]) : entityLink(r.entity));
          li.appendChild(document.createTextNode(" ")); li.appendChild(pill(r.status === "historical" ? "historical" : "current", r.status === "historical" ? "" : "pill-ok"));
          if (r.days) li.appendChild(h("span", "muted", " · seen on " + r.days.length + " day" + (r.days.length > 1 ? "s" : "")));
          ul.appendChild(li);
        });
        panel.appendChild(ul);
        if (m.next) { panel.appendChild(h("p", "note", "Partial list: the first 200 of " + num(m.total) + ".")); var more = h("a", "btn btn-sm", "Whole history (JSON)"); more.href = n.links.self + "/history"; panel.appendChild(more); }
      }).catch(function (err) {
        if (err.name === "AbortError") return;
        wait.textContent = "The history could not be loaded: " + err.message; wait.className = "graph-error";
        panel.appendChild(btn("Try again", function () { historyPanel(n); }));
      });
    })();
  }

  // ── paths ──
  function setEnd(which, n) {
    pathEnds[which] = { id: n.id, label: n.label, type: n.type };
    $("graph-" + which).value = n.label;
    if (mode !== "path") { mode = "path"; selected = null; }
    load(true);
  }
  function showPaths(body) {
    var old = pos, seen = {};
    nodes = []; edges = []; byId = {}; edgeById = {}; pos = {}; paths = body.data; lastMeta = body.meta; pathOn = paths.length ? 0 : -1; selected = null;
    paths.forEach(function (p) {
      merge(p.entities.filter(function (n) { return !seen[n.id] && (seen[n.id] = 1); }), p.relationships);
    });
    ["start", "end"].forEach(function (k) { var n = byId[pathEnds[k].id]; if (n) { pathEnds[k].label = n.label; $("graph-" + k).value = n.label; } });
    place0(old); recount();
    nodes.forEach(function (n) { n.hidden = null; });
    draw(); fitted = false; start(1);
    var m = body.meta;
    status.textContent = paths.length ? num(paths.length) + " path" + (paths.length > 1 ? "s" : "") + ", shortest first (" + m.search_ms + " ms)" : "No path found";
    if (!paths.length) state("empty", m.partial ? "The search stopped before exploring everything: no path found does not mean that none exists. Narrow the filters or shorten the path."
      : "No path within these limits (" + m.max_hops + " steps at most, through: " + m.through.join(", ") + ").");
    partial(m.partial ? "Partial search: it stopped before exploring everything. Other paths may exist."
      : m.more_may_exist ? "Limited to " + m.max_paths + " paths: others may exist." : "");
    pathPanel(m); highlight();
  }
  function pathPanel(m) {
    head("Paths", pathEnds.start && pathEnds.end ? pathEnds.start.label + " → " + pathEnds.end.label : "");
    panel.appendChild(h("p", "note", "A path is a chain of observed relations. It does not show that its two ends share an operator."));
    if (!m) { panel.appendChild(h("p", "muted", "Pick two entities, then “Find paths”.")); return; }
    if (!paths.length) { panel.appendChild(h("p", "muted", m.note || "No path.")); return; }
    paths.forEach(function (p, i) {
      var box = h("div", "graph-path" + (i === pathOn ? " graph-path-on" : ""));
      var t = btn("Path " + (i + 1) + " · " + p.hops + " step" + (p.hops > 1 ? "s" : ""), function () { pathOn = i; selected = null; highlight(); pathPanel(m); }, "graph-path-head");
      t.setAttribute("aria-pressed", i === pathOn);
      box.appendChild(t);
      var tags = h("p", "");
      tags.appendChild(document.createTextNode("weakest link: ")); tags.appendChild(confPill(p.weakest_qualification));
      if (p.contains_correlation) tags.appendChild(pill("contains a correlation", "pill-cluster"));
      if (!p.all_active) tags.appendChild(pill("not all seen in the last 7 days"));
      box.appendChild(tags);
      box.appendChild(h("p", "muted", p.common_period ? "All its relations were known between " + p.common_period.from + " and " + p.common_period.to + "."
        : "Its relations were never all observed over the same days, or some carry no date."));
      var ol = h("ol", "graph-list graph-steps");
      p.relationships.forEach(function (r) {
        var li = h("li"), a = byId[r.from], b = byId[r.to];
        li.appendChild(entityLink(a)); li.appendChild(document.createTextNode(" — " + r.label + (r.source === r.from ? " → " : " ← "))); li.appendChild(entityLink(b));
        li.appendChild(document.createTextNode(" ")); li.appendChild(confPill(r.confidence));
        var why = btn(span(r), function () { select("edge", r.id); }, "graph-why"); why.title = "Evidence of this step"; li.appendChild(why);
        li.appendChild(h("span", "graph-caveat", r.caveat));
        ol.appendChild(li);
      });
      box.appendChild(ol); panel.appendChild(box);
    });
  }

  // ── entity pickers (main search, and the two ends of a path) ──
  function picker(input, onPick) {
    var list = input.parentNode.querySelector(".graph-suggest"), timer = 0, ctl = null;
    function close() { list.hidden = true; list.textContent = ""; }
    input.addEventListener("input", function () {
      clearTimeout(timer);
      if (ctl) ctl.abort();
      var q = input.value.trim();
      if (q.length < 2) { close(); return; }
      timer = setTimeout(function () {
        ctl = new AbortController();
        getJSON(API + "/search?limit=12&q=" + encodeURIComponent(q), ctl.signal).then(function (body) {
          list.textContent = "";
          body.data.forEach(function (n) {
            var li = h("li"), b = h("button", "", ""); b.type = "button";
            b.appendChild(h("span", "pill", TAX.entities[n.type].label)); b.appendChild(document.createTextNode(" " + n.label));
            b.appendChild(h("span", "muted", " · " + num(n.relations) + " relations"));
            b.addEventListener("click", function () { close(); onPick(n); });
            li.appendChild(b); list.appendChild(li);
          });
          if (!body.data.length) list.appendChild(h("li", "muted graph-none", "No entity matches."));
          list.hidden = false;
        }).catch(function (err) {
          if (err.name === "AbortError") return;
          list.textContent = ""; list.appendChild(h("li", "graph-none graph-error", err.message)); list.hidden = false;
        });
      }, 220);
    });
    input.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") close();
      if (ev.key === "Enter") { ev.preventDefault(); var b = list.querySelector("button"); if (b) b.click(); }
      if (ev.key === "ArrowDown") { var f = list.querySelector("button"); if (f) { ev.preventDefault(); f.focus(); } }
    });
    list.addEventListener("keydown", function (ev) {
      var cur = document.activeElement.parentNode;
      if (ev.key === "ArrowDown" && cur.nextSibling) { ev.preventDefault(); cur.nextSibling.querySelector("button").focus(); }
      if (ev.key === "ArrowUp") { ev.preventDefault(); if (cur.previousSibling) cur.previousSibling.querySelector("button").focus(); else input.focus(); }
      if (ev.key === "Escape") { close(); input.focus(); }
    });
    document.addEventListener("click", function (ev) { if (!input.parentNode.contains(ev.target)) close(); });
  }
  picker($("graph-q"), function (n) { $("graph-q").value = ""; recenter(n.id); });
  ["start", "end"].forEach(function (k) {
    picker($("graph-" + k), function (n) { pathEnds[k] = { id: n.id, label: n.label, type: n.type }; $("graph-" + k).value = n.label; });
    $("graph-" + k).addEventListener("input", function () { if (!$("graph-" + k).value.trim()) pathEnds[k] = null; });
  });
  $("graph-find").addEventListener("click", function () { selected = null; load(true); });

  // ── saved views: kept in this browser, exchanged as files (the site has no accounts) ──
  function savedAll() { try { return JSON.parse(localStorage.getItem(STORE) || "[]"); } catch (e) { return []; } }
  function savedWrite(list) {
    try { localStorage.setItem(STORE, JSON.stringify(list)); return true; }
    catch (e) { alert("This browser refused to store the view (storage full or disabled). Use “Download” to keep it as a file."); return false; }
  }
  function capture(title, notes, id) {
    var now = new Date().toISOString(), positions = {};
    nodes.forEach(function (n) { positions[n.id] = [Math.round(pos[n.id].x), Math.round(pos[n.id].y), pos[n.id].fixed ? 1 : 0]; });
    function strip(n) { var o = {}; Object.keys(n).forEach(function (k) { if (["links_", "g", "text", "plus", "tip", "a", "b", "line", "hit", "mark"].indexOf(k) < 0) o[k] = n[k]; }); return o; }
    return { format: "offensive.agency graph view", version: SAVE_VERSION, id: id || "view_" + Date.now().toString(36), title: title, notes: notes,
      created_at: now, updated_at: now, saved_at: now, data_day: DEF.ref_day, mode: mode, center: center, query: pageQuery().toString(),
      selected: selected, path_on: pathOn, positions: positions, transform: tf,
      graph: { nodes: nodes.map(strip), edges: edges.map(strip), paths: paths, meta: lastMeta } };
  }
  function openSaved(v) {
    if (!v || v.format !== "offensive.agency graph view" || v.version > SAVE_VERSION || !v.graph) { alert("This file is not a saved view this page can read."); return; }
    if (loadCtl) loadCtl.abort();
    restore(new URLSearchParams(v.query));
    history.pushState(null, "", location.pathname + (v.query ? "?" + v.query : ""));
    drawChips(); links(mode === "graph" ? apiQuery().toString() : "");
    nodes = []; edges = []; byId = {}; edgeById = {}; pos = {}; expansions = {};
    paths = v.graph.paths || []; pathOn = v.path_on == null ? -1 : v.path_on; lastMeta = v.graph.meta;
    snapshot = { saved_at: v.saved_at, data_day: v.data_day, title: v.title };
    merge(v.graph.nodes, v.graph.edges);
    nodes.forEach(function (n) { var p = v.positions[n.id]; if (p) pos[n.id] = { x: p[0], y: p[1], vx: 0, vy: 0, fixed: !!p[2] }; });
    place0(null);
    selected = v.selected && (byId[v.selected.id] || edgeById[v.selected.id]) ? v.selected : null;
    state(""); draw(); summary();
    if (v.transform) { tf = v.transform; apply(); labels(); fitted = true; } else fit();
    if (selected) select(selected.kind, selected.id); else if (mode === "path") pathPanel(lastMeta); else overview();
    highlight();
    $("graph-saved-list").hidden = true;
  }
  function download(name, text, type) {
    var a = h("a"), url = URL.createObjectURL(new Blob([text], { type: type }));
    a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
  }
  function slug(t) { return (t || "view").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 50) || "view"; }
  function savedPanel(editing) {
    var box = $("graph-saved-list"), list = savedAll();
    box.textContent = ""; box.hidden = false;
    box.appendChild(h("h2", "", "Saved views"));
    box.appendChild(h("p", "muted", "Kept in this browser only: the site has no accounts, so nothing is stored on the server and no link is published. To share a view, download it and send the file; the other person opens it with “Open a file”. A saved view is a picture of the data on its day, entities loaded by hand and positions included."));
    var f = h("div", "graph-save-form"), title = h("input", "input"), notes = h("textarea", "input");
    title.type = "text"; title.placeholder = "Title"; title.maxLength = 120; title.setAttribute("aria-label", "Title of the view");
    notes.placeholder = "Notes of the analyst"; notes.rows = 3; notes.maxLength = 4000; notes.setAttribute("aria-label", "Notes");
    var cur = editing ? list.filter(function (v) { return v.id === editing; })[0] : null;
    title.value = cur ? cur.title : (center || (pathEnds.start ? pathEnds.start.label + " to " + (pathEnds.end || {}).label : "Overview")) + " · " + DEF.ref_day;
    notes.value = cur ? cur.notes : "";
    f.appendChild(title); f.appendChild(notes);
    var row = h("div", "graph-actions");
    row.appendChild(btn(cur ? "Update “" + cur.title + "” with the current view" : "Save the current view", function () {
      if (!nodes.length) { alert("There is nothing drawn to save."); return; }
      var v = capture(title.value.trim() || "Untitled view", notes.value, cur ? cur.id : null), all = savedAll();
      if (cur) { v.created_at = cur.created_at; all = all.map(function (o) { return o.id === cur.id ? v : o; }); } else all.unshift(v);
      if (all.length > MAX_SAVED) { alert("At most " + MAX_SAVED + " views are kept here. Delete one, or download this one as a file."); return; }
      if (savedWrite(all)) savedPanel();
    }, "btn btn-sm btn-primary"));
    row.appendChild(btn("Download the current view", function () { var v = capture(title.value.trim() || "Untitled view", notes.value); download("graph-" + slug(v.title) + ".json", JSON.stringify(v, null, 1), "application/json"); }));
    var file = h("input"); file.type = "file"; file.accept = "application/json,.json"; file.hidden = true;
    file.addEventListener("change", function () {
      if (!file.files[0]) return;
      var rd = new FileReader();
      rd.onload = function () { try { openSaved(JSON.parse(rd.result)); } catch (e) { alert("This file could not be read as a saved view."); } };
      rd.readAsText(file.files[0]);
    });
    row.appendChild(file); row.appendChild(btn("Open a file", function () { file.click(); }));
    row.appendChild(btn("Close", function () { box.hidden = true; }));
    f.appendChild(row); box.appendChild(f);
    if (!list.length) { box.appendChild(h("p", "muted", "No view saved yet.")); return; }
    var ul = h("ul", "graph-list graph-saved-items");
    list.forEach(function (v) {
      var li = h("li");
      li.appendChild(h("strong", "", v.title));
      li.appendChild(h("span", "muted", " · " + v.mode + " · " + v.graph.nodes.length + " entities · saved " + v.updated_at.slice(0, 10) + ", data of " + known(v.data_day)));
      if (v.notes) li.appendChild(h("p", "graph-notes", v.notes));
      var r = h("div", "graph-actions");
      r.appendChild(btn("Open", function () { openSaved(v); }, "btn btn-sm btn-primary"));
      r.appendChild(btn("Edit title and notes", function () { savedPanel(v.id); }));
      r.appendChild(btn("Download", function () { download("graph-" + slug(v.title) + ".json", JSON.stringify(v, null, 1), "application/json"); }));
      r.appendChild(btn("Delete", function () { if (confirm("Delete the saved view “" + v.title + "”?")) { savedWrite(savedAll().filter(function (o) { return o.id !== v.id; })); savedPanel(); } }));
      li.appendChild(r); ul.appendChild(li);
    });
    box.appendChild(ul);
  }
  $("graph-save").addEventListener("click", function () { savedPanel(); $("graph-saved-list").querySelector("input").focus(); });
  $("graph-saved").addEventListener("click", function () { var box = $("graph-saved-list"); if (box.hidden) savedPanel(); else box.hidden = true; });

  // ── picture of the graph as drawn, with its legend and date ──
  var PIC = { bg: "#0d0f15", text: "#b9bfcb", strong: "#eef0f4", ink: "#9aa3b5", violet: "#a99ff0", warn: "#fab219", crit: "#f0605d", ok: "#4fd24f" };
  var FILL = { agent: "#a970ff", ip: "#6b93ff", domain: "#ecd9ae", asn: "#7d8697", hoster: "#4d5565", cert: "#a99ff0", port: "#4d5565", service: "#f0605d", cluster: "#fab219" };
  function picture() {
    var b = nodes.length ? bounds() : [0, 0, 400, 200], pad = 60, legendH = 96;
    var w = Math.max(760, b[2] - b[0] + pad * 2 + 240), hgt = b[3] - b[1] + pad * 2 + legendH;
    var out = el("svg", { xmlns: NS, width: Math.round(w), height: Math.round(hgt), viewBox: "0 0 " + Math.round(w) + " " + Math.round(hgt), "font-family": "system-ui, sans-serif" });
    out.appendChild(el("rect", { width: "100%", height: "100%", fill: PIC.bg }));
    var g = el("g", { transform: "translate(" + (pad - b[0]) + "," + (pad - b[1]) + ")" });
    var on = pathOn >= 0 && paths[pathOn] ? paths[pathOn].relationships.map(function (r) { return r.id; }) : null;
    edges.forEach(function (e) {
      var a = pos[e.source], c = pos[e.target], st = { x1: a.x.toFixed(1), y1: a.y.toFixed(1), x2: c.x.toFixed(1), y2: c.y.toFixed(1), stroke: e.confidence === "correlation" ? PIC.violet : PIC.ink,
        "stroke-width": on && on.indexOf(e.id) >= 0 ? 3 : 1.3, "stroke-opacity": e.status === "not_observed" ? .5 : e.active ? 1 : .4 };
      if (e.confidence === "probable") st["stroke-dasharray"] = "5 4";
      if (e.confidence === "correlation") { st["stroke-dasharray"] = "1.5 4"; st["stroke-linecap"] = "round"; }
      if (e.status === "appeared") { st.stroke = PIC.ok; st["stroke-width"] = 2.4; }
      if (e.status === "not_observed") st["stroke-dasharray"] = "7 5";
      g.appendChild(el("line", st));
      if (e.status && e.status !== "both") g.appendChild(el("text", { x: (a.x + c.x) / 2, y: (a.y + c.y) / 2 + 4, "text-anchor": "middle", "font-size": 13, "font-weight": 700, fill: e.status === "appeared" ? PIC.ok : PIC.warn }, e.status === "appeared" ? "+" : "−"));
    });
    nodes.forEach(function (n) {
      var p = pos[n.id], r = SIZE[n.type] || 6, k = el("g", { transform: "translate(" + p.x.toFixed(1) + "," + p.y.toFixed(1) + ")" });
      k.appendChild(el("path", { d: shape(n.type, r), fill: colorOf(n) || FILL[n.type], "fill-opacity": n.active ? 1 : .45, stroke: n.id === center ? "#ecd9ae" : PIC.bg, "stroke-width": n.id === center ? 2.5 : 1.5 }));
      if (!n.active) k.appendChild(el("circle", { r: r + 3.5, fill: "none", stroke: PIC.ink, "stroke-dasharray": "2 3", "stroke-width": 1 }));
      if (n.text.style.display !== "none") k.appendChild(el("text", { x: r + 4, y: 4, "font-size": ALWAYS_LABEL[n.type] ? 12 : 11, "font-weight": ALWAYS_LABEL[n.type] ? 650 : 400, fill: ALWAYS_LABEL[n.type] ? PIC.strong : PIC.text }, n.label));
      if (n.hidden > 0) k.appendChild(el("text", { x: -r - 3, y: -r - 2, "text-anchor": "end", "font-size": 9.5, "font-weight": 600, fill: PIC.warn }, "+" + num(n.hidden)));
      g.appendChild(k);
    });
    out.appendChild(g);
    var y = hgt - legendH + 18, x = 20, lg = el("g", { "font-size": 11, fill: PIC.text });
    lg.appendChild(el("line", { x1: 0, y1: y - 16, x2: w, y2: y - 16, stroke: "#232733" }));
    Object.keys(TAX.entities).forEach(function (k) {
      if (!nodes.some(function (n) { return n.type === k; })) return;
      var s = el("g", { transform: "translate(" + (x + 7) + "," + (y - 4) + ")" }); s.appendChild(el("path", { d: shape(k, 6), fill: FILL[k] })); lg.appendChild(s);
      lg.appendChild(el("text", { x: x + 18, y: y }, TAX.entities[k].label)); x += 34 + TAX.entities[k].label.length * 6.4;
    });
    y += 20; x = 20;
    [["confirmed", null], ["probable", "5 4"], ["correlation (shared feature, not ownership)", "1.5 4"]].forEach(function (c) {
      var l = { x1: x, y1: y - 4, x2: x + 26, y2: y - 4, stroke: c[1] === "1.5 4" ? PIC.violet : PIC.ink, "stroke-width": 1.6 }; if (c[1]) l["stroke-dasharray"] = c[1];
      lg.appendChild(el("line", l)); lg.appendChild(el("text", { x: x + 32, y: y }, c[0])); x += 48 + c[0].length * 6.2;
    });
    lg.appendChild(el("text", { x: x, y: y }, "faded or ringed: not seen in the last 7 days · +N: relations not loaded"));
    y += 20;
    var what = mode === "path" && pathEnds.start && pathEnds.end ? "paths from " + pathEnds.start.label + " to " + pathEnds.end.label
      : mode === "compare" && lastMeta ? (center || "overview") + ", " + lastMeta.at_a + " against " + lastMeta.at_b + " (+ appeared, − not observed)" : (center || "overview");
    lg.appendChild(el("text", { x: 20, y: y, fill: PIC.strong }, "offensive.agency · " + what + " · " + num(nodes.length) + " entities, " + num(edges.length) + " relations" + (partialBox.hidden ? "" : " · partial view")));
    y += 18;
    lg.appendChild(el("text", { x: 20, y: y }, "Generated " + new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC · data to " + (snapshot ? snapshot.data_day : DEF.ref_day) + " · data by ONYPHE · a relation is an observation, not an attribution"));
    out.appendChild(lg);
    return { text: '<?xml version="1.0" encoding="UTF-8"?>\n' + new XMLSerializer().serializeToString(out), w: Math.round(w), h: Math.round(hgt) };
  }
  function picName(ext) { return "offensive-agency-graph-" + slug(mode === "path" ? "path" : center || "overview") + "-" + DEF.ref_day + "." + ext; }
  $("graph-svg-export").addEventListener("click", function () {
    if (!nodes.length) { alert("There is nothing drawn to export."); return; }
    download(picName("svg"), picture().text, "image/svg+xml");
  });
  $("graph-png-export").addEventListener("click", function () {
    if (!nodes.length) { alert("There is nothing drawn to export."); return; }
    var pic = picture(), img = new Image(), scale = Math.min(2, 8000 / Math.max(pic.w, pic.h));
    img.onload = function () {
      var cv = document.createElement("canvas"); cv.width = Math.round(pic.w * scale); cv.height = Math.round(pic.h * scale);
      cv.getContext("2d").drawImage(img, 0, 0, cv.width, cv.height);
      cv.toBlob(function (blob) {
        if (!blob) { alert("The picture could not be produced by this browser. Use the SVG export."); return; }
        var a = h("a"), url = URL.createObjectURL(blob); a.href = url; a.download = picName("png"); document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
      }, "image/png");
    };
    img.onerror = function () { alert("The picture could not be produced by this browser. Use the SVG export."); };
    img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(pic.text);
  });

  // ── filters, modes, history ──
  form.addEventListener("submit", function (ev) { ev.preventDefault(); });
  form.addEventListener("change", function (ev) {
    var t = ev.target;
    if (t.type === "search" || t.type === "file" || t.closest(".graph-save-form")) return;
    if (mode === "path" && t.closest("#graph-path-row")) { drawChips(); return; }   // a path search is launched by its button
    load(true);
  });
  form.querySelectorAll("[data-mode]").forEach(function (b) {
    b.addEventListener("click", function () {
      if (mode === b.dataset.mode) return;
      mode = b.dataset.mode; selected = null; expansions = {};
      if (mode === "path" && !pathEnds.start && center) { var c = byId[center]; pathEnds.start = { id: center, label: c ? c.label : center.slice(center.indexOf(":") + 1) }; $("graph-start").value = pathEnds.start.label; }
      if (mode === "compare" && !form.elements.at_a.value) {
        var d = new Date(DEF.ref_day + "T00:00:00Z"); d.setUTCDate(d.getUTCDate() - 14);
        var a = d.toISOString().slice(0, 10); form.elements.at_a.value = a < DEF.days[0] ? DEF.days[0] : a;
      }
      clearGraph(); load(true);
    });
  });
  $("graph-reset").addEventListener("click", function () {
    var keep = new URLSearchParams();
    if (mode !== "graph") keep.set("mode", mode);
    if (center) keep.set("center", center);
    ["start", "end"].forEach(function (k) { if (mode === "path" && pathEnds[k]) keep.set(k, pathEnds[k].id); });
    if (mode === "compare") ["at_a", "at_b"].forEach(function (k) { if (form.elements[k].value) keep.set(k, form.elements[k].value); });
    var labels2 = { start: pathEnds.start, end: pathEnds.end };
    restore(keep);
    ["start", "end"].forEach(function (k) { if (labels2[k] && pathEnds[k]) { pathEnds[k] = labels2[k]; $("graph-" + k).value = labels2[k].label; } });
    expansions = {}; load(true);
  });
  window.addEventListener("popstate", function () { restore(); selected = null; expansions = {}; clearGraph(); load(false); });
  window.addEventListener("resize", function () { if (nodes.length) fit(); });

  restore();
  load(false);
})();
