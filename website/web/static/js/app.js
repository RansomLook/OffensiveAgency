// Menu button, column sorting, chart hover and copy buttons. Served as a file so pages need no inline script.
(function () {
  // ── narrow screens: bring the current menu entry into view ──
  var nav = document.querySelector(".topbar nav"), cur = nav && nav.querySelector("a.active");
  if (cur && nav.scrollWidth > nav.clientWidth) nav.scrollLeft += cur.getBoundingClientRect().left - nav.getBoundingClientRect().left - (nav.clientWidth - cur.offsetWidth) / 2;

  // ── Menu button: shown only when the links do not fit on one line (without JavaScript the menu scrolls sideways) ──
  var bar = document.querySelector(".topbar"), toggle = bar && bar.querySelector(".nav-toggle");
  if (toggle && nav) {
    var setOpen = function (on) { bar.classList.toggle("open", on); toggle.setAttribute("aria-expanded", on ? "true" : "false"); };
    var fit = function () {
      var open = bar.classList.contains("open");
      bar.classList.remove("collapsed");
      var over = nav.scrollWidth > nav.clientWidth + 1;
      bar.classList.toggle("collapsed", over);
      setOpen(over && open);
    };
    var pending = 0;
    window.addEventListener("resize", function () { cancelAnimationFrame(pending); pending = requestAnimationFrame(fit); });
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(fit);
    fit();
    toggle.addEventListener("click", function () { setOpen(!bar.classList.contains("open")); });
    document.addEventListener("keydown", function (ev) { if (ev.key === "Escape" && bar.classList.contains("open")) { setOpen(false); toggle.focus(); } });
    document.addEventListener("click", function (ev) { if (bar.classList.contains("open") && !bar.contains(ev.target)) setOpen(false); });
  }

  // ── sortable tables ──
  // a cell may carry its sort value in data-sort (a curve, for instance)
  function cellVal(tr, i) { var td = tr.children[i]; return td ? (td.dataset.sort !== undefined ? td.dataset.sort : td.textContent.trim()) : ""; }
  function cmp(a, b) {
    var na = parseFloat(a.replace(/[^\d.\-]/g, "")), nb = parseFloat(b.replace(/[^\d.\-]/g, ""));
    if (a !== "" && b !== "" && !isNaN(na) && !isNaN(nb) && /^\d/.test(a) && /^\d/.test(b)) return na - nb;
    return a.localeCompare(b, "en", { numeric: true });
  }
  // Each header gets a real button, so sorting works from the keyboard and screen readers hear the order (aria-sort).
  document.querySelectorAll("table.sortable thead th").forEach(function (th, i) {
    th.classList.add("sort");
    if (th.textContent.trim()) {
      var btn = document.createElement("button");
      btn.type = "button"; btn.className = "th-sort";
      while (th.firstChild) btn.appendChild(th.firstChild);
      th.appendChild(btn);
    }
    th.addEventListener("click", function () {
      var table = th.closest("table"), tbody = table.tBodies[0], rows = Array.prototype.slice.call(tbody.rows);
      var dir = th.dataset.dir === "asc" ? -1 : 1;
      table.querySelectorAll("th.sorted").forEach(function (o) { o.classList.remove("sorted"); o.removeAttribute("aria-sort"); });
      th.dataset.dir = dir === 1 ? "asc" : "desc"; th.classList.add("sorted");
      th.setAttribute("aria-sort", dir === 1 ? "ascending" : "descending");
      rows.sort(function (r1, r2) { return dir * cmp(cellVal(r1, i), cellVal(r2, i)); });
      rows.forEach(function (r) { tbody.appendChild(r); });
    });
  });

  // ── filter a table by the text of its rows (the box stays hidden without JavaScript) ──
  document.querySelectorAll("input[data-filter]").forEach(function (input) {
    var id = input.dataset.filter, table = document.getElementById(id), count = document.querySelector('[data-filter-count="' + id + '"]');
    var box = input.closest("[data-filter-box]");
    if (!table) return;
    if (box) box.hidden = false;
    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase(), n = 0;
      Array.prototype.forEach.call(table.tBodies[0].rows, function (tr) {
        var show = !q || tr.textContent.toLowerCase().indexOf(q) !== -1;
        tr.hidden = !show; if (show) n++;
      });
      if (count) count.textContent = n + (n === 1 ? " agent" : " agents");
    });
  });

  // ── chart hover: crosshair and tooltip ──
  document.querySelectorAll("svg.chart[data-payload]").forEach(function (svg) {
    var p = JSON.parse(svg.dataset.payload), wrap = svg.parentNode, tip = wrap.querySelector(".tip"), cross = svg.querySelector(".cross");
    var n = Math.max(1, p.days.length - 1);
    function move(ev) {
      var box = svg.getBoundingClientRect(), scale = p.width / box.width;
      var px = ((ev.touches ? ev.touches[0].clientX : ev.clientX) - box.left) * scale;
      var i = Math.round((px - p.left) / (p.right - p.left) * n);
      if (i < 0 || i > n) { leave(); return; }
      var cx = p.left + (p.right - p.left) * i / n;
      cross.setAttribute("x1", cx); cross.setAttribute("x2", cx); cross.style.opacity = 1;
      tip.textContent = "";
      var head = document.createElement("strong"); head.textContent = p.days[i]; tip.appendChild(head);
      p.series.slice().sort(function (a, b) { return b.values[i] - a.values[i]; }).forEach(function (s) {
        var row = document.createElement("span"), dot = document.createElement("i"), val = document.createElement("b");
        dot.style.background = s.color; val.textContent = s.values[i];
        row.appendChild(dot); row.appendChild(document.createTextNode(s.name)); row.appendChild(val); tip.appendChild(row);
      });
      tip.hidden = false;
      var left = cx / scale, flip = left > box.width * 0.6;
      tip.style.left = (flip ? left - tip.offsetWidth - 14 : left + 14) + "px";
    }
    function leave() { tip.hidden = true; cross.style.opacity = 0; }
    svg.addEventListener("mousemove", move); svg.addEventListener("touchmove", move, { passive: true });
    svg.addEventListener("mouseleave", leave); svg.addEventListener("touchend", leave);
  });

  // ── copy buttons ──
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(btn.dataset.copy).then(function () {
        var old = btn.textContent; btn.textContent = "Copied"; btn.classList.add("copied");
        setTimeout(function () { btn.textContent = old; btn.classList.remove("copied"); }, 1200);
      });
    });
  });
})();
