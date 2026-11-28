// Relationship graph, drawn with Pivotick (static/vendor/pivotick). This file is the glue: it reads the
// tracker's graph API, tells the library how each entity and relation looks, fills the side panels with the
// evidence, and declares the pivot that loads more relations on demand.
// The view is defined by the URL (centre, depth, size, filters): changing any of them reloads the page.
(function () {
  var app = document.getElementById("pvt-app");
  if (!app || typeof Pivotick === "undefined") return;
  var $ = function (id) { return document.getElementById(id); };
  var API = app.dataset.api, CLASSIC = app.dataset.classic, TAX = JSON.parse(app.dataset.taxonomy), COLORS = JSON.parse(app.dataset.colors), DEF = JSON.parse(app.dataset.defaults);
  var statusBox = $("pvt-status"), stateBox = $("pvt-state"), partialBox = $("pvt-partial"), form = $("pvt-form");
  var q = new URLSearchParams(location.search), center = q.get("center");
  var PASS = ["center", "depth", "nodes", "types", "relations", "confidence", "scope", "from", "to", "agent", "country", "asn", "org"];
  var graph = null;

  // ── helpers ──
  function h(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function link(text, href) { var a = h("a", "", text); a.href = href; return a; }
  function num(n) { return Number(n).toLocaleString("en-US"); }
  function known(v) { return v === null || v === undefined || v === "" ? "unknown" : String(v); }
  function enc(id) { return encodeURIComponent(id).replace(/%3A/g, ":"); }
  function getJSON(url, signal) {
    return fetch(url, { headers: { Accept: "application/json" }, signal: signal }).then(function (r) {
      return r.json().catch(function () { throw new Error("The server sent an answer that could not be read."); }).then(function (j) {
        if (!r.ok) throw new Error((j.error || {}).message || "The request failed (" + r.status + ").");
        return j;
      });
    }, function (err) {
      if (err && err.name === "AbortError") throw err;
      throw new Error("The server could not be reached. Check the connection and try again.");
    });
  }
  function state(kind, text, retry) {
    stateBox.textContent = ""; stateBox.hidden = !kind;
    stateBox.className = "graph-state" + (kind ? " graph-state-" + kind : "");
    if (!kind) return;
    stateBox.appendChild(h("p", "", text));
    if (retry) { var b = h("button", "btn btn-sm", "Try again"); b.type = "button"; b.addEventListener("click", retry); stateBox.appendChild(b); }
  }
  function apiQuery() {
    var p = new URLSearchParams();
    PASS.forEach(function (k) { if (q.get(k)) p.set(k, q.get(k)); });
    return p.toString();
  }
  function isNode(x) { return x instanceof Pivotick.Node; }
  function isEdge(x) { return x instanceof Pivotick.Edge; }

  // ── how things look: one shape per entity type, one line style per qualification ──
  function poly(k, r, rot) {
    var d = "";
    for (var i = 0; i < k; i++) { var a = rot + i * 2 * Math.PI / k; d += (i ? "L" : "M") + (r * Math.cos(a)).toFixed(1) + "," + (r * Math.sin(a)).toFixed(1); }
    return d + "Z";
  }
  var NODE_STYLE = {
    agent: { shape: "circle", size: 22, color: "#a970ff" }, ip: { shape: "circle", size: 11, color: "#6b93ff" },
    domain: { shape: "square", size: 12, color: "#ecd9ae" }, asn: { shape: { d: poly(4, 14, 0) }, size: 14, color: "#7d8697" },
    hoster: { shape: { d: poly(4, 14, 0) }, size: 14, color: "#4d5565" }, cert: { shape: "triangle", size: 12, color: "#a99ff0" },
    port: { shape: "square", size: 9, color: "#4d5565" }, service: { shape: { d: poly(5, 15, -Math.PI / 2) }, size: 15, color: "#f0605d" },
    cluster: { shape: "hexagon", size: 17, color: "#fab219" }
  };
  var EDGE_STYLE = {
    confirmed: { strokeColor: "#9aa3b5" }, probable: { strokeColor: "#9aa3b5", dashed: true, animateDash: false },
    correlation: { strokeColor: "#a99ff0", dashed: true, animateDash: false }, unknown: { strokeColor: "#5a6170", dashed: true, animateDash: false }
  };

  // ── API records -> Pivotick data. Keys are the words shown in the table and the filters. ──
  function toNode(x) {
    var p = x.properties || {}, d = { label: x.label, entity: TAX.entities[x.type].label, type: x.type, first_seen: x.first_seen, last_seen: x.last_seen,
      seen_last_7_days: !!x.active, relations: x.relations, available: x.available == null ? null : x.available, links: x.links };
    ["country", "asn", "hoster", "network_kind", "subject_cn", "issuer_cn", "fingerprint_md5", "hosts_active", "hosts_total", "default_port", "summary", "agent"].forEach(function (k) {
      if (p[k] !== undefined && p[k] !== null) d[k] = p[k];
    });
    if (p.agents) d.agents = Object.keys(p.agents);
    if (p.c2 && p.c2.length) d.c2 = p.c2;
    if (p.reverse_dns && p.reverse_dns.length) d.reverse_dns = p.reverse_dns;
    if (p.behind_cdn !== undefined) d.behind_cdn = !!p.behind_cdn;
    return { id: x.id, data: d, style: x.type === "agent" && COLORS[x.id.slice(6)] ? { color: COLORS[x.id.slice(6)] } : undefined };
  }
  function toEdge(e) {
    return { id: e.id, from: e.source, to: e.target, data: { relation: e.label, kind: e.type, qualification: e.confidence, first_seen: e.first_seen, last_seen: e.last_seen,
      seen_last_7_days: !!e.active, days_observed: e.observation_count, sources: e.sources, freshness: (e.freshness || {}).label, record: e.links.self } };
  }
  function degree(node) {
    var n = 0;
    [node.edgesOut, node.edgesIn].forEach(function (m) { if (m) n += typeof m.size === "number" ? m.size : Object.keys(m).length; });
    return n;
  }
  function notLoaded(node) { var a = node.getData().available; return a == null ? null : Math.max(a - degree(node), 0); }

  // ── side panel: properties ──
  function nodeRows(node) {
    var d = node.getData(), rows = [["Identifier", node.id], ["Type", d.entity], ["First observed", known(d.first_seen)],
      ["Last observed", known(d.last_seen) + (d.last_seen && !d.seen_last_7_days ? " (not seen in the last 7 days)" : "")]];
    [["country", "Country"], ["asn", "ASN"], ["hoster", "Hoster"], ["network_kind", "Network type"], ["reverse_dns", "Reverse DNS"], ["agents", "Agents observed"],
      ["c2", "C2 on the same address"], ["behind_cdn", "Behind a CDN"], ["subject_cn", "Certificate subject"], ["issuer_cn", "Certificate issuer"],
      ["fingerprint_md5", "Fingerprint (MD5)"], ["hosts_active", "Hosts, last 7 days"], ["hosts_total", "Hosts, whole history"], ["default_port", "Default port"],
      ["agent", "Variant of"], ["summary", "About"]].forEach(function (k) {
      var v = d[k[0]];
      if (v === undefined) return;
      rows.push([k[1], Array.isArray(v) ? v.join(", ") : v === true ? "yes" : v === false ? "no" : String(v)]);
    });
    var left = notLoaded(node);
    rows.push(["Relations drawn", num(degree(node)) + (left == null ? "" : " of " + num(d.available) + " with the current filters")]);
    if (left) rows.push(["Relations not loaded", num(left)]);
    return rows.map(function (r) { return { name: r[0], value: r[1] }; });
  }
  function edgeRows(edge) {
    var d = edge.getData(), rel = TAX.relations[d.kind] || {};
    return [["From", edge.from.getData().label], ["To", edge.to.getData().label], ["Relation", d.relation + " (" + d.kind + ")"],
      ["Qualification", d.qualification + " · " + (TAX.confidence[d.qualification] || "")], ["First observed", known(d.first_seen)],
      ["Last observed", known(d.last_seen)], ["Days observed", known(d.days_observed)], ["Freshness", known(d.freshness)],
      ["Sources", (d.sources || []).join(", ") || "unknown"], ["Identifier", edge.id], ["Meaning", rel.meaning || "unknown"]
    ].map(function (r) { return { name: r[0], value: r[1] }; });
  }

  // ── side panel: what a link means, its evidence, and what to do from an entity ──
  function limitPanel(sel) {
    if (!isEdge(sel)) return null;
    var rel = TAX.relations[sel.getData().kind];
    if (!rel) return null;
    var box = h("div", "oa-panel");
    box.appendChild(h("p", "oa-limit", rel.caveat));
    return box;
  }
  function evidencePanel(sel, _panel, ctx) {
    if (!isEdge(sel)) return null;
    return getJSON(sel.getData().record, ctx.signal).then(function (body) {
      var d = body.data, box = h("div", "oa-panel");
      box.appendChild(h("p", "", d.explanation));
      box.appendChild(h("h4", "", "How it was established")); box.appendChild(h("p", "", d.method));
      if (d.evidence.length) {
        box.appendChild(h("h4", "", "Rule and evidence"));
        var ul = h("ul");
        d.evidence.forEach(function (x) {
          var li = h("li"), det = x.details || {}, parts = [];
          Object.keys(det).forEach(function (k) { if (k !== "queries" && k !== "fingerprints" && k !== "days") parts.push(k.replace(/_/g, " ") + ": " + (Array.isArray(det[k]) ? det[k].join(", ") : typeof det[k] === "object" ? JSON.stringify(det[k]) : det[k])); });
          li.appendChild(h("strong", "", x.type.replace(/_/g, " ")));
          li.appendChild(document.createTextNode((parts.length ? " · " + parts.join(" · ") : "") + " · " + (x.sources.join(", ") || "source unknown")));
          (det.queries || []).forEach(function (qq) { li.appendChild(h("code", "", qq)); });
          ul.appendChild(li);
        });
        box.appendChild(ul);
      }
      box.appendChild(h("h4", "", "Observations · " + (d.observation_count == null ? "unknown" : num(d.observation_count))));
      if (d.evidence_note) box.appendChild(h("p", "oa-limit", d.evidence_note));
      if (d.observations_note) box.appendChild(h("p", "", d.observations_note));
      var ol = h("ul");
      d.observations.slice(0, 30).forEach(function (o) { ol.appendChild(h("li", "", o.observed_at + " · " + o.source_name.join(", "))); });
      if (d.observations.length > 30) ol.appendChild(h("li", "", "… " + (d.observations.length - 30) + " more, in the JSON record"));
      box.appendChild(ol);
      box.appendChild(h("h4", "", "Strength, in facts"));
      var fl = h("ul"), f = d.confidence_factors;
      Object.keys(f).forEach(function (k) {
        var v = f[k], t = v.value === null || v.value === undefined ? "unknown" : v.value === true ? "yes" : v.value === false ? "no" : String(v.value);
        if (Array.isArray(v.detail) && v.detail.length) t += " (" + v.detail.join(", ") + ")"; else if (typeof v.detail === "string") t += " (" + v.detail + ")";
        fl.appendChild(h("li", "", k.replace(/_/g, " ") + ": " + t));
      });
      box.appendChild(fl);
      box.appendChild(h("p", "", d.confidence_note));
      var ls = h("div", "oa-links"); ls.appendChild(link("Full record (JSON)", sel.getData().record)); box.appendChild(ls);
      return box;
    }, function (err) {
      if (err.name === "AbortError") throw err;
      var box = h("div", "oa-panel");
      box.appendChild(h("p", "oa-err", "The evidence could not be loaded: " + err.message));
      box.appendChild(link("Open the record", sel.getData().record));
      return box;
    });
  }
  function explorePanel(sel) {
    if (!isNode(sel)) return null;
    var d = sel.getData(), box = h("div", "oa-panel"), left = notLoaded(sel), ls = h("div", "oa-links");
    if (left) box.appendChild(h("p", "", num(left) + " of its relations are not on the graph. Press P (Pivot), or right-click it, to see what there is and choose what to load."));
    if (sel.id !== center) ls.appendChild(link("Centre the graph here", "?center=" + enc(sel.id)));
    if (d.links && d.links.html) ls.appendChild(link("Open its page", d.links.html));
    ls.appendChild(link("History (JSON)", d.links.self + "/history"));
    ls.appendChild(link("Entity (JSON)", d.links.self));
    ls.appendChild(link("Path from here", CLASSIC + "?mode=path&start=" + enc(sel.id)));
    ls.appendChild(link("Compare two dates", CLASSIC + "?mode=compare&center=" + enc(sel.id)));
    box.appendChild(ls);
    return box;
  }
  function readingPanel() {
    var box = h("div", "oa-panel");
    box.appendChild(h("p", "oa-limit", "A link is an observation, not an attribution. Two entities joined by an address, a network, a certificate or a build are not shown to share an operator."));
    return box;
  }

  // ── the pivot: what else is related to the selected entities ──
  // Counts are asked first and are exact for the choices made; nothing is fetched above the cap.
  function entityUrl(node) { return API + "/entities/" + enc(node.id); }
  function narrowQuery(narrowing) {
    var p = new URLSearchParams();
    if (narrowing.relation && narrowing.relation.length) p.set("relations", narrowing.relation.join(","));
    if (narrowing.entity && narrowing.entity.length) p.set("types", narrowing.entity.join(","));
    if (narrowing.recent) p.set("scope", "active");
    return p;
  }
  function count(node, extra, signal) {
    var p = new URLSearchParams(extra.toString()); p.set("batch", "1");
    return getJSON(entityUrl(node) + "/neighbors?" + p.toString(), signal).then(function (b) { return b.meta.total; });
  }
  var relationsPivot = {
    id: "observed-relations", label: "Observed relations", maxCandidates: DEF.max_batch,
    summarize: function (nodes, narrowing, ctx) {
      var base = narrowQuery(narrowing), top = narrowing.top ? parseInt(narrowing.top, 10) : 0;
      return Promise.all(nodes.map(function (nd) { return getJSON(entityUrl(nd), ctx.signal); })).then(function (records) {
        var kinds = {};
        records.forEach(function (r) { Object.keys(r.data.relations_by_type).forEach(function (k) { kinds[k] = 1; }); });
        var list = Object.keys(kinds);
        // one count per relation type, under the same choices as the fetch
        return Promise.all(list.map(function (k) {
          var p = new URLSearchParams(base.toString()); p.set("relations", k);
          return Promise.all(nodes.map(function (nd) { return count(nd, p, ctx.signal); })).then(function (ns) { return ns.reduce(function (a, b) { return a + b; }, 0); });
        })).then(function (counts) {
          var picked = narrowing.relation && narrowing.relation.length ? narrowing.relation : list, total = 0;
          list.forEach(function (k, i) { if (picked.indexOf(k) >= 0) total += counts[i]; });
          return { total: top ? Math.min(total, top * nodes.length) : total, facets: [
            { key: "relation", label: "Relation", type: "multiselect", options: list.map(function (k, i) { return { label: TAX.relations[k].label + " (" + k + ")", value: k, count: counts[i] }; }) },
            { key: "recent", label: "Seen in the last 7 days only", type: "boolean" },
            { key: "top", label: "Only the most connected, per entity", type: "select",
              options: [{ label: "all of them", value: "" }].concat([25, 50, 100, DEF.max_batch].map(function (v) { return { label: "the " + v + " most connected not yet on the graph", value: String(v) }; })) }
          ] };
        });
      });
    },
    fetch: function (nodes, narrowing, ctx) {
      var base = narrowQuery(narrowing), top = narrowing.top ? Math.min(parseInt(narrowing.top, 10), DEF.max_batch) : 0;
      var drawn = {}, ns = {}, es = {};
      graph.getNodes().forEach(function (n) { drawn[n.id] = 1; });
      // "The N most connected" means N that are not on the graph yet: the server walks the neighbours in a fixed
      // order whose head is usually what is already drawn, so batches are read until N new ones are in hand.
      function walk(nd, cursor, fresh, calls) {
        var p = new URLSearchParams(base.toString());
        p.set("batch", String(DEF.max_batch));
        if (cursor) p.set("cursor", cursor);
        return getJSON(entityUrl(nd) + "/neighbors?" + p.toString(), ctx.signal).then(function (a) {
          var keep = {};
          a.data.nodes.forEach(function (x) {
            if (top && fresh >= top) return;
            if (!drawn[x.id] && !ns[x.id]) fresh++;
            else if (top && !drawn[x.id]) return;
            ns[x.id] = toNode(x); keep[x.id] = 1;
          });
          a.data.edges.forEach(function (e) { var o = e.source === nd.id ? e.target : e.source; if (keep[o] || drawn[o]) es[e.id] = toEdge(e); });
          if (top && fresh < top && a.meta.next_cursor && calls < 8) return walk(nd, a.meta.next_cursor, fresh, calls + 1);
        });
      }
      return Promise.all(nodes.map(function (nd) { return walk(nd, null, 0, 1); })).then(function () {
        return { nodes: Object.keys(ns).map(function (k) { return ns[k]; }), edges: Object.keys(es).map(function (k) { return es[k]; }) };
      });
    }
  };

  // ── page chrome: search to change the centre, exports, links to the classic view ──
  (function search() {
    var input = $("pvt-q"), list = input.parentNode.querySelector(".graph-suggest"), timer = 0, ctl = null;
    function close() { list.hidden = true; list.textContent = ""; }
    input.addEventListener("input", function () {
      clearTimeout(timer); if (ctl) ctl.abort();
      var text = input.value.trim();
      if (text.length < 2) { close(); return; }
      timer = setTimeout(function () {
        ctl = new AbortController();
        getJSON(API + "/search?limit=12&q=" + encodeURIComponent(text), ctl.signal).then(function (body) {
          list.textContent = "";
          body.data.forEach(function (n) {
            var li = h("li"), a = h("a", "", ""); a.href = "?center=" + enc(n.id);
            a.appendChild(h("span", "pill", TAX.entities[n.type].label)); a.appendChild(document.createTextNode(" " + n.label));
            a.appendChild(h("span", "muted", " · " + num(n.relations) + " relations"));
            li.appendChild(a); list.appendChild(li);
          });
          if (!body.data.length) list.appendChild(h("li", "muted graph-none", "No entity matches."));
          list.hidden = false;
        }).catch(function (err) { if (err.name !== "AbortError") { list.textContent = ""; list.appendChild(h("li", "graph-none graph-error", err.message)); list.hidden = false; } });
      }, 220);
    });
    input.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") close();
      if (ev.key === "Enter") { ev.preventDefault(); var a = list.querySelector("a"); if (a) location.assign(a.href); }
    });
    document.addEventListener("click", function (ev) { if (!input.parentNode.contains(ev.target)) close(); });
  })();
  form.addEventListener("change", function (ev) { if (ev.target.type !== "search") form.submit(); });
  (function links() {
    var a = apiQuery();
    $("pvt-json").href = API + (a ? "?" + a : "");
    ["csv", "graphml"].forEach(function (f) { $("pvt-" + f).href = API + "/export?format=" + f + (a ? "&" + a : ""); });
    if (center) { $("pvt-path").href = CLASSIC + "?mode=path&start=" + enc(center); $("pvt-compare").href = CLASSIC + "?mode=compare&center=" + enc(center); }
  })();

  // ── load, then hand over to the library ──
  function load() {
    var a = apiQuery();
    state("loading", "Loading…"); statusBox.textContent = "Loading…";
    getJSON(API + (a ? "?" + a : "")).then(function (body) {
      var d = body.data, m = body.meta;
      if (!d.nodes.length) { state("empty", "No entity matches these filters."); statusBox.textContent = "Nothing to draw"; return; }
      state("");
      var left = d.nodes.reduce(function (s, n) { return s + (n.hidden || 0); }, 0), why = [];
      statusBox.textContent = num(m.nodes) + " entities and " + num(m.edges) + " relations at first" + (d.center ? "" : " · overview: the agents and the addresses running two of them or more");
      if (m.truncated) why.push("Limited to " + m.node_limit + " entities, the most connected first.");
      if (left) why.push(num(left) + " relations of the entities drawn are not loaded: select an entity and pivot to load them.");
      partialBox.hidden = !why.length; partialBox.textContent = why.length ? "Partial view. " + why.join(" ") : "";
      graph = new Pivotick($("pvt-graph"), { nodes: d.nodes.map(toNode), edges: d.edges.map(toEdge) }, {
        isDirected: true,
        simulation: { useWorker: false },   // a blob: worker is refused by the site's Content-Security-Policy
        render: {
          nodeTypeAccessor: function (n) { return n.getData().type; }, nodeStyleMap: NODE_STYLE,
          edgeTypeAccessor: function (e) { return e.getData().qualification; }, edgeStyleMap: EDGE_STYLE,
          defaultNodeStyle: { badges: function (n) {
            var k = notLoaded(n);
            return k ? [{ text: k > 99 ? "99+" : String(k), color: "#fab219", title: num(k) + " relations not loaded" }] : [];
          } }
        },
        callbacks: { onNodeDbclick: function (_ev, n) { if (n.id !== center) location.assign("?center=" + enc(n.id)); } },
        UI: {
          mode: "full", theme: "dark", notes: { enabled: false },
          editors: { nodeCreator: { enabled: false }, edgeCreator: { enabled: false }, nodeEditor: { enabled: false }, edgeEditor: { enabled: false }, deletion: { enabled: false } },
          mainHeader: {
            nodeHeaderMap: { title: function (n) { return n.getData().label; }, subtitle: function (n) { return n.getData().entity; } },
            edgeHeaderMap: { title: function (e) { return e.from.getData().label + " " + e.getData().relation + " " + e.to.getData().label; },
              subtitle: function (e) { return e.getData().qualification; } }
          },
          propertiesPanel: { nodePropertiesMap: nodeRows, edgePropertiesMap: edgeRows },
          extraPanels: [
            { id: "oa-limit", title: function (sel) { return isEdge(sel) ? "What it does not prove" : ""; }, render: limitPanel, order: 1 },
            { id: "oa-evidence", title: function (sel) { return isEdge(sel) ? "Evidence" : ""; }, render: evidencePanel, order: 2 },
            { id: "oa-explore", title: function (sel) { return isNode(sel) ? "From here" : ""; }, render: explorePanel, order: 3 },
            { id: "oa-reading", title: "Reading this graph", render: readingPanel, alwaysVisible: true, order: 9 }
          ],
          filter: { excludeKeys: ["links", "available", "label", "summary", "fingerprint_md5", "reverse_dns"],
            edgeFacets: [{ key: "qualification", label: "Qualification" }, { key: "relation", label: "Relation" }] },
          legend: { sections: [
            // declared, because agents are drawn in their own colours: one swatch per entity type all the same
            { key: "type", title: "Entity", entries: function (g) {
              var seen = {};
              g.getNodes().forEach(function (n) { seen[n.getData().type] = 1; });
              return Object.keys(TAX.entities).filter(function (k) { return seen[k]; }).map(function (k) { return { id: k, label: TAX.entities[k].label, color: NODE_STYLE[k].color }; });
            } },
            { key: "qualification", title: "Qualification", scope: "edge" }] }
        },
        pivots: [relationsPivot]
      });
      window.offensiveAgencyGraph = graph;   // for the browser test, and for a curious analyst's console
      graph.on("ready", function () { app.dataset.ready = "1"; });
    }).catch(function (err) {
      statusBox.textContent = "Not loaded";
      state("error", err.message, load);
    });
  }
  load();
})();
