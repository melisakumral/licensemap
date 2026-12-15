// licensemap dashboard: hash-routed pages over one JSON state, refreshed
// whenever the server announces a new scan over server-sent events.
(function () {
  "use strict";

  var CATS = ["permissive", "weak-copyleft", "strong-copyleft", "network-copyleft", "unknown"];
  var CAT_LABEL = {
    "permissive": "Permissive", "weak-copyleft": "Weak copyleft", "strong-copyleft": "Strong copyleft",
    "network-copyleft": "Network copyleft", "unknown": "Unknown"
  };
  var LEVEL_LABEL = { ok: "compatible", conditional: "conditions", conflict: "conflict", unknown: "unknown" };
  var RULE_SHORT = { conditional: "cond", denied: "deny", incompatible: "incomp", unknown: "unkn", "not-allowed": "allow" };
  var ROUTES = ["overview", "tree", "licenses", "matrix", "sbom", "about"];

  var state = null;
  var pkgs = {};
  var ui = {
    eco: "", hidden: {}, problemsOnly: false,
    search: "", cat: "", ecoFilter: "", sort: "verdict", asc: false, license: "",
    cell: null, preview: "spdx"
  };

  // ---- token and API ----------------------------------------------------
  var params = new URLSearchParams(location.search);
  var token = params.get("token") || sessionStorage.getItem("lm-token") || "";
  if (params.get("token")) {
    sessionStorage.setItem("lm-token", token);
    history.replaceState(null, "", location.pathname + location.hash);
  }

  function api(path, init) {
    init = init || {};
    init.headers = { "X-Licensemap-Token": token };
    return fetch(path, init).then(function (r) {
      if (r.status === 401) throw new Error("The access token is missing or wrong. Open the link printed by 'licensemap serve'.");
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r;
    });
  }

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function catOf(c) { return CATS.indexOf(c) >= 0 ? c : "unknown"; }
  function catTag(c) { c = catOf(c); return '<span class="cat-tag c-' + c + '">' + CAT_LABEL[c] + "</span>"; }
  function sevTag(s) { return s ? '<span class="sev sev-' + s + '">' + s + "</span>" : ""; }
  function lvWord(l) { return '<span class="lv-word ' + esc(l) + '">' + esc(LEVEL_LABEL[l] || l) + "</span>"; }
  function plural(n, w) {
    if (n === 1) return n + " " + w;
    return n + " " + (w.slice(-1) === "y" ? w.slice(0, -1) + "ies" : w + "s");
  }
  function fmtTime(t) {
    if (!t) return "-";
    var d = new Date(t);
    return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  function emptyArt(title, text) {
    return '<svg viewBox="0 0 120 96" aria-hidden="true">' +
      '<rect class="e-paper" x="22" y="8" width="70" height="82" rx="6"/>' +
      '<path class="e-line" d="M34 26h40M34 38h46M34 50h30M34 62h38"/>' +
      '<g transform="rotate(-12 88 66)"><rect class="e-stamp" x="62" y="52" width="50" height="26" rx="5"/>' +
      '<text class="e-stamp-t" x="87" y="69" text-anchor="middle">CLEAR</text></g></svg>' +
      "<b>" + esc(title) + "</b><span>" + esc(text) + "</span>";
  }

  // ---- theme ---------------------------------------------------------------
  function applyTheme(t) {
    document.documentElement.setAttribute("data-theme", t);
    $("theme").querySelector("use").setAttribute("href", t === "dark" ? "#i-sun" : "#i-moon");
  }
  var savedTheme = localStorage.getItem("lm-theme");
  // The archive is a light, paper-first design; dark is one click away.
  applyTheme(params.get("theme") === "dark" ? "dark" : savedTheme || "light");
  $("theme").addEventListener("click", function () {
    var t = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    localStorage.setItem("lm-theme", t);
    applyTheme(t);
  });

  // ---- router --------------------------------------------------------------
  function route() {
    var r = (location.hash.replace(/^#\/?/, "").split("?")[0]) || "overview";
    if (ROUTES.indexOf(r) < 0) r = "overview";
    document.querySelectorAll(".page").forEach(function (p) { p.classList.toggle("active", p.dataset.page === r); });
    document.querySelectorAll(".nav a").forEach(function (a) { a.classList.toggle("active", a.dataset.route === r); });
    if (r === "sbom" && state) loadPreview(ui.preview);
    if (r === "tree" && state) renderTree();
    window.scrollTo(0, 0);
  }
  window.addEventListener("hashchange", route);

  // ---- data ----------------------------------------------------------------
  function load() {
    return api("api/state").then(function (r) { return r.json(); }).then(function (s) {
      state = s;
      pkgs = {};
      s.packages.forEach(function (p) { pkgs[p.id] = p; });
      $("banner").hidden = !s.error;
      $("banner").textContent = s.error ? "The last rescan failed, showing the previous result: " + s.error : "";
      renderAll();
    }).catch(function (e) {
      $("banner").hidden = false;
      $("banner").textContent = e.message;
    });
  }

  function connect() {
    var es = new EventSource("api/events?token=" + encodeURIComponent(token));
    var last = -1;
    es.addEventListener("state", function (ev) {
      setLive(true);
      var v = JSON.parse(ev.data).version;
      if (v !== last) { last = v; load(); }
    });
    es.onerror = function () { setLive(false); };
  }
  function setLive(on) {
    $("live").className = "live " + (on ? "on" : "off");
    $("live-text").textContent = on ? "live, watching manifests" : "reconnecting";
  }

  $("rescan").addEventListener("click", function () {
    var b = $("rescan");
    b.classList.remove("spin");
    void b.offsetWidth;
    b.classList.add("spin");
    api("api/rescan", { method: "POST" }).then(load).catch(function (e) {
      $("banner").hidden = false;
      $("banner").textContent = e.message;
    });
  });

  function renderAll() {
    renderSidebar();
    renderOverview();
    renderTree();
    renderLicenses();
    renderMatrix();
    renderSBOM();
    $("about-version").textContent = "licensemap " + (state.tool_version || "dev");
    route();
  }

  // ---- sidebar -------------------------------------------------------------
  function renderSidebar() {
    $("side-project").textContent = state.project || "(no project)";
    $("side-license").textContent = state.project_license || "no license";
    $("scan-time").textContent = "scanned " + fmtTime(state.scanned_at);
    var b = $("badge-tree");
    b.hidden = !state.errors;
    b.textContent = state.errors;
    document.title = "licensemap · " + (state.project || "");
  }

  // ---- overview ------------------------------------------------------------
  function renderOverview() {
    var s = state;
    var total = s.packages.length;
    $("ov-title").textContent = s.project || "Overview";
    $("ov-lede").textContent = total + " packages across " + plural(s.ecosystems.length, "manifest") +
      ", checked against " + (s.project_license || "a closed-source project") +
      (s.policy.file ? " with the policy in " + s.policy.file.split(/[\\/]/).pop() : " with the default policy") + ".";
    $("ov-license").textContent = s.project_license || "none";
    var pc = catOf(s.project_category);
    $("ov-license-cat").className = "cat-tag c-" + pc;
    $("ov-license-cat").textContent = CAT_LABEL[pc];
    $("ov-license-src").textContent = "read from " + (s.project_license_source || "-");

    var ribbon = "", legend = "";
    s.categories.forEach(function (c) {
      if (!c.count) return;
      ribbon += '<span class="c-' + c.category + '" style="width:' + (100 * c.count / Math.max(total, 1)) + '%;background:var(--cat)" title="' + esc(c.label + ": " + c.count) + '"></span>';
      legend += '<li><i class="dot c-' + c.category + '"></i><b>' + c.count + "</b>" + esc(c.label) + "</li>";
    });
    $("ov-ribbon").innerHTML = ribbon;
    $("ov-ribbon-legend").innerHTML = legend;

    var stamp = $("ov-stamp");
    if (s.errors) {
      stamp.className = "stamp";
      stamp.innerHTML = '<span class="stamp-big">' + s.errors + '</span><span class="stamp-small">' + (s.errors === 1 ? "violation" : "violations") + "</span>";
    } else if (s.warned) {
      stamp.className = "stamp warn";
      stamp.innerHTML = '<span class="stamp-big">' + s.warned + '</span><span class="stamp-small">to review</span>';
    } else {
      stamp.className = "stamp clear";
      stamp.innerHTML = '<span class="stamp-big">OK</span><span class="stamp-small">cleared</span>';
    }

    $("kpi-packages").textContent = total;
    var direct = s.packages.filter(function (p) { return p.direct; }).length;
    $("kpi-packages-sub").textContent = direct + " direct, " + (total - direct) + " transitive";
    miniBars($("kpi-eco"), s.ecosystems.map(function (e) { return { v: e.count, label: e.ecosystem, bad: false }; }));

    $("kpi-licenses").textContent = s.licenses.length;
    var top = s.licenses[0];
    $("kpi-licenses-sub").textContent = top ? "most used: " + top.license + " (" + top.count + ")" : "none found";
    donut($("kpi-donut"), s.categories);

    $("kpi-errors").textContent = s.errors;
    $("kpi-errors-sub").textContent = plural(s.warned, "warning") + (s.excepted ? ", " + plural(s.excepted, "exception") : "");
    var rules = {};
    s.findings.forEach(function (f) { if (f.severity !== "info") rules[f.rule] = (rules[f.rule] || 0) + 1; });
    miniBars($("kpi-rules"), Object.keys(rules).sort().map(function (k) { return { v: rules[k], label: RULE_SHORT[k] || k.slice(0, 4), bad: k !== "conditional" }; }));

    var ident = s.packages.filter(function (p) { return p.license !== "unknown"; }).length;
    var pct = total ? Math.round(100 * ident / total) : 100;
    $("kpi-ident").textContent = pct + "%";
    $("kpi-ident-sub").textContent = ident + " of " + total + " licenses found locally";
    gauge($("kpi-gauge"), pct);

    var seenPkg = {};
    var list = s.findings.filter(function (f) {
      if (f.severity === "info" || seenPkg[f.package]) return false;
      seenPkg[f.package] = true;
      return true;
    }).slice(0, 7);
    if (!list.length) {
      $("ov-findings").innerHTML = '<li class="empty">' + emptyArt("Nothing to review", "Every dependency passes the policy.") + "</li>";
    } else {
      $("ov-findings").innerHTML = list.map(function (f) {
        return '<li class="finding" data-id="' + esc(f.package) + '">' + sevTag(f.severity) +
          '<span class="f-name">' + esc(f.name) + ' <span class="muted mono">' + esc(f.version) + "</span></span>" +
          '<span class="lic c-' + catOf(pkgs[f.package] && pkgs[f.package].category) + '">' + esc(f.license) + "</span>" +
          '<span class="f-msg">' + esc(f.message) + "</span>" +
          '<span class="f-path">' + esc((f.path || []).join(" › ")) + "</span></li>";
      }).join("");
    }

    $("ov-eco-note").textContent = plural(s.roots.length, "manifest");
    $("ov-eco").innerHTML = s.ecosystems.map(function (e) {
      var bars = "";
      var mine = s.packages.filter(function (p) { return p.ecosystem === e.ecosystem; });
      mine.forEach(function (p) {
        var h = 6 + Math.round(20 * (p.confidence || 0.15));
        bars += '<i style="height:' + h + 'px" class="' + (p.severity === "error" ? "bad" : "") + '" title="' + esc(p.name) + '"></i>';
      });
      return '<div class="eco"><span class="eco-badge ' + e.ecosystem + '">' + esc(e.ecosystem) + "</span>" +
        "<div><b>" + esc(e.manifest) + "</b><small>" + e.count + " packages, " + e.direct + " direct, " + plural(e.problems, "problem") + "</small></div>" +
        '<div class="bars">' + bars + "</div></div>";
    }).join("");

    depthChart($("ov-depth"), s.depths);
  }

  function svgNS(tag, attrs) {
    var e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (var k in attrs) if (Object.prototype.hasOwnProperty.call(attrs, k)) e.setAttribute(k, attrs[k]);
    return e;
  }

  function miniBars(svg, items) {
    svg.innerHTML = "";
    if (!items.length) {
      svg.appendChild(svgNS("line", { x1: 0, y1: 30, x2: 96, y2: 30, stroke: "var(--edge)", "stroke-width": 2 }));
      return;
    }
    var max = Math.max.apply(null, items.map(function (i) { return i.v; }).concat([1]));
    var w = 96 / items.length;
    items.forEach(function (it, i) {
      var h = Math.max(3, 24 * it.v / max);
      svg.appendChild(svgNS("rect", {
        x: i * w + 3, y: 26 - h, width: w - 6, height: h, rx: 2,
        fill: it.bad ? "var(--terra)" : "var(--forest)", opacity: it.bad ? 0.85 : 0.7
      }));
      var t = svgNS("text", { x: i * w + w / 2, y: 35, "text-anchor": "middle" });
      t.textContent = it.label;
      svg.appendChild(t);
    });
  }

  function donut(svg, cats) {
    svg.innerHTML = "";
    var total = cats.reduce(function (a, c) { return a + c.count; }, 0) || 1;
    var r = 14, circ = 2 * Math.PI * r, off = 0;
    svg.appendChild(svgNS("circle", { cx: 18, cy: 18, r: r, fill: "none", stroke: "var(--edge-soft)", "stroke-width": 6 }));
    cats.forEach(function (c) {
      if (!c.count) return;
      var len = circ * c.count / total;
      svg.appendChild(svgNS("circle", {
        cx: 18, cy: 18, r: r, fill: "none", stroke: "var(--c-" + c.category + ")", "stroke-width": 6,
        "stroke-dasharray": len + " " + (circ - len), "stroke-dashoffset": -off, transform: "rotate(-90 18 18)"
      }));
      off += len;
    });
  }

  function gauge(svg, pct) {
    svg.innerHTML = "";
    var arc = "M8 32 A40 40 0 0 1 88 32";
    svg.appendChild(svgNS("path", { d: arc, fill: "none", stroke: "var(--edge-soft)", "stroke-width": 7, "stroke-linecap": "round" }));
    var p = svgNS("path", { d: arc, fill: "none", stroke: pct >= 95 ? "var(--forest)" : "var(--ochre)", "stroke-width": 7, "stroke-linecap": "round", pathLength: 100, "stroke-dasharray": pct + " 100" });
    svg.appendChild(p);
  }

  function depthChart(svg, depths) {
    svg.innerHTML = "";
    if (!depths || !depths.length) return;
    var max = Math.max.apply(null, depths.concat([1]));
    var w = 320 / depths.length;
    depths.forEach(function (n, i) {
      var h = 60 * n / max;
      svg.appendChild(svgNS("rect", { x: i * w + 8, y: 70 - h, width: w - 16, height: h, rx: 4 }));
      var t = svgNS("text", { x: i * w + w / 2, y: 86, "text-anchor": "middle" });
      t.textContent = "level " + (i + 1) + " · " + n;
      svg.appendChild(t);
    });
  }

  // ---- tree ----------------------------------------------------------------
  function renderTreeControls() {
    var eco = '<button type="button" class="chip' + (ui.eco === "" ? " on" : "") + '" data-eco="">All</button>';
    state.ecosystems.forEach(function (e) {
      eco += '<button type="button" class="chip' + (ui.eco === e.ecosystem ? " on" : "") + '" data-eco="' + e.ecosystem + '">' + esc(e.ecosystem) + "</button>";
    });
    $("tree-eco").innerHTML = eco;
    $("tree-cats").innerHTML = state.categories.filter(function (c) { return c.count; }).map(function (c) {
      return '<button type="button" class="chip cat c-' + c.category + (ui.hidden[c.category] ? " off" : " on") + '" data-cat="' + c.category + '"><i class="dot"></i>' + esc(c.label) + " " + c.count + "</button>";
    }).join("");
  }

  function renderTree() {
    if (!state) return;
    renderTreeControls();
    var n = window.LMTree.render($("tree-svg"), state.tree, pkgs, {
      eco: ui.eco, hidden: ui.hidden, problemsOnly: ui.problemsOnly,
      onSelect: openDrawer, onHover: hover
    });
    $("tree-empty").hidden = n > 0;
    $("tree-scroll").hidden = n === 0;
    if (!n) $("tree-empty").innerHTML = emptyArt(ui.problemsOnly ? "No problem branches" : "No dependencies", ui.problemsOnly ? "Every branch passes the policy." : "The manifests declare no dependencies.");
  }

  $("tree-eco").addEventListener("click", function (e) {
    var b = e.target.closest("[data-eco]");
    if (!b) return;
    ui.eco = b.dataset.eco;
    renderTree();
  });
  $("tree-cats").addEventListener("click", function (e) {
    var b = e.target.closest("[data-cat]");
    if (!b) return;
    ui.hidden[b.dataset.cat] = !ui.hidden[b.dataset.cat];
    renderTree();
  });
  $("tree-problems").addEventListener("change", function (e) {
    ui.problemsOnly = e.target.checked;
    renderTree();
  });

  function hover(id, ev) {
    var tip = $("tooltip");
    if (!id) { tip.hidden = true; return; }
    var p = pkgs[id];
    if (!p) return;
    tip.innerHTML = "<b>" + esc(p.name) + "</b> " + esc(p.version) + "<br>" + esc(p.license) + " · " + esc(CAT_LABEL[catOf(p.category)]) +
      "<br>" + esc(LEVEL_LABEL[p.verdict.level] || "") + ": " + esc(p.verdict.reason);
    tip.hidden = false;
    tip.style.left = Math.min(ev.clientX + 14, innerWidth - 340) + "px";
    tip.style.top = (ev.clientY + 14) + "px";
  }

  // ---- licenses ------------------------------------------------------------
  function renderLicenses() {
    $("lic-cards").innerHTML = state.licenses.map(function (l) {
      var c = catOf(l.category);
      var names = l.packages.slice(0, 5).map(function (id) { return "<span>" + esc(pkgs[id] ? pkgs[id].name : id) + "</span>"; }).join("");
      if (l.packages.length > 5) names += "<span>+" + (l.packages.length - 5) + "</span>";
      return '<article class="card lic-card c-' + c + (ui.license === l.license ? " active" : "") + '" data-license="' + esc(l.license) + '">' +
        '<div class="lid">' + esc(l.license) + '</div><div class="lname">' + esc(l.name || (l.license === "unknown" ? "not identified" : "expression or unlisted license")) + "</div>" +
        '<div class="lcount">' + l.count + "<small>" + (l.count === 1 ? "package" : "packages") + "</small></div>" +
        catTag(c) + '<div class="lpk">' + names + "</div></article>";
    }).join("");

    var catSel = $("pkg-cat");
    if (catSel.options.length === 1) {
      CATS.forEach(function (c) { catSel.add(new Option(CAT_LABEL[c], c)); });
    }
    var ecoSel = $("pkg-eco");
    if (ecoSel.options.length === 1) {
      state.ecosystems.forEach(function (e) { ecoSel.add(new Option(e.ecosystem, e.ecosystem)); });
    }
    renderTable();
  }

  var LEVEL_RANK = { conflict: 3, unknown: 2, conditional: 1, ok: 0 };
  function renderTable() {
    var q = ui.search.toLowerCase();
    var rows = state.packages.filter(function (p) {
      if (ui.cat && catOf(p.category) !== ui.cat) return false;
      if (ui.ecoFilter && p.ecosystem !== ui.ecoFilter) return false;
      if (ui.license && p.license !== ui.license) return false;
      return !q || (p.name + " " + p.license + " " + p.version).toLowerCase().indexOf(q) >= 0;
    });
    var key = ui.sort;
    rows.sort(function (a, b) {
      var x, y;
      if (key === "verdict") { x = LEVEL_RANK[a.verdict.level]; y = LEVEL_RANK[b.verdict.level]; }
      else if (key === "category") { x = CATS.indexOf(catOf(a.category)); y = CATS.indexOf(catOf(b.category)); }
      else if (key === "confidence") { x = a.confidence; y = b.confidence; }
      else { x = String(a[key]).toLowerCase(); y = String(b[key]).toLowerCase(); }
      var r = x < y ? -1 : x > y ? 1 : a.name.localeCompare(b.name);
      return ui.asc ? r : -r;
    });
    document.querySelectorAll("#pkg-table th").forEach(function (th) {
      th.classList.toggle("sorted", th.dataset.sort === key);
      th.classList.toggle("asc", th.dataset.sort === key && ui.asc);
    });
    $("pkg-table").querySelector("tbody").innerHTML = rows.map(function (p) {
      var c = catOf(p.category);
      var conf = Math.round((p.confidence || 0) * 100);
      return '<tr data-id="' + esc(p.id) + '"><td><span class="pname">' + esc(p.name) + '</span><span class="pver">' + esc(p.version) + "</span></td>" +
        '<td><span class="eco-tag">' + esc(p.ecosystem) + "</span></td>" +
        '<td><span class="lic c-' + c + '">' + esc(p.license) + "</span></td><td>" + catTag(c) + "</td>" +
        "<td>" + lvWord(p.verdict.level) + "</td>" +
        '<td><span class="meter' + (conf < 90 ? " low" : "") + '"><i style="width:' + conf + '%"></i></span><span class="mono small">' + conf + "%</span></td>" +
        '<td class="src">' + esc(p.source) + "</td></tr>";
    }).join("");
    $("pkg-empty").hidden = rows.length > 0;
    if (!rows.length) $("pkg-empty").innerHTML = emptyArt("No packages match", "Clear the filters to see every package.");
  }

  $("pkg-search").addEventListener("input", function (e) { ui.search = e.target.value; renderTable(); });
  $("pkg-cat").addEventListener("change", function (e) { ui.cat = e.target.value; renderTable(); });
  $("pkg-eco").addEventListener("change", function (e) { ui.ecoFilter = e.target.value; renderTable(); });
  document.querySelector("#pkg-table thead").addEventListener("click", function (e) {
    var th = e.target.closest("th[data-sort]");
    if (!th) return;
    if (ui.sort === th.dataset.sort) ui.asc = !ui.asc;
    else { ui.sort = th.dataset.sort; ui.asc = th.dataset.sort === "name" || th.dataset.sort === "license"; }
    renderTable();
  });
  $("lic-cards").addEventListener("click", function (e) {
    var c = e.target.closest("[data-license]");
    if (!c) return;
    ui.license = ui.license === c.dataset.license ? "" : c.dataset.license;
    renderLicenses();
  });

  // ---- matrix ----------------------------------------------------------------
  function projectColumn() {
    var c = catOf(state.project_category);
    return c === "unknown" ? "permissive" : c;
  }

  function renderMatrix() {
    var m = state.matrix;
    var mine = projectColumn();
    $("mx-lede").textContent = "Can code under the row's license go into a project under the column's license and be distributed? Your project (" +
      (state.project_license || "no license, treated as closed source") + ") is the highlighted column; the numbers count your dependencies.";
    var html = '<div class="mx-h">dependency ↓ / project →</div>';
    m.projects.forEach(function (p) {
      html += '<div class="mx-h col' + (p === mine ? " mine" : "") + '"><span><i class="dot c-' + p + '"></i>' + esc(CAT_LABEL[p]) + "</span></div>";
    });
    m.rows.forEach(function (row, ri) {
      var d = m.deps[ri];
      html += '<div class="mx-h row"><i class="dot c-' + d + '"></i>' + esc(CAT_LABEL[d]) + "</div>";
      row.forEach(function (cell) {
        var key = cell.project + "|" + cell.dep;
        var ids = cell.project === mine ? (state.cells[key] || []) : null;
        var sel = ui.cell === key;
        html += '<div class="cell ' + cell.verdict.level + (cell.project === mine ? " mine" : "") + (sel ? " sel" : "") + '" data-key="' + key + '" tabindex="0">' +
          '<span class="lvl">' + esc(LEVEL_LABEL[cell.verdict.level]) + "</span>" +
          (ids ? '<span class="cnt' + (ids.length ? "" : " zero") + '">' + ids.length + "</span>" : "") + "</div>";
      });
    });
    $("matrix").innerHTML = html;
    if (!ui.cell) {
      var worst = null, worstRank = -1;
      m.rows.forEach(function (row) {
        row.forEach(function (c) {
          var k = c.project + "|" + c.dep;
          var r = LEVEL_RANK[c.verdict.level] * 10 + (c.dep === "unknown" ? 0 : 5);
          if (c.project === mine && (state.cells[k] || []).length && r > worstRank) { worst = k; worstRank = r; }
        });
      });
      ui.cell = worst || mine + "|permissive";
      renderMatrix();
      return;
    }
    renderNote();

    var pairs = state.packages.filter(function (p) { return p.verdict.level !== "ok"; });
    pairs.sort(function (a, b) { return LEVEL_RANK[b.verdict.level] - LEVEL_RANK[a.verdict.level] || a.name.localeCompare(b.name); });
    $("mx-pairs-note").textContent = plural(pairs.length, "dependency") + " not plainly compatible with " + (state.project_license || "a closed-source project");
    $("mx-pairs").innerHTML = pairs.length ? pairs.map(function (p) {
      return '<li class="pair" data-id="' + esc(p.id) + '">' + lvWord(p.verdict.level) + "<div><b>" + esc(p.name) +
        '</b> <span class="lic c-' + catOf(p.category) + '">' + esc(p.license) + "</span><p>" + esc(p.verdict.reason) + "</p></div></li>";
    }).join("") : '<li class="empty">' + emptyArt("All pairs compatible", "Every dependency license fits the project license.") + "</li>";

    var pol = state.policy;
    var pills = function (list, cls) {
      return list.length ? list.map(function (x) { return '<span class="pill ' + cls + '">' + esc(x) + "</span>"; }).join("") : '<span class="muted small">none</span>';
    };
    $("mx-policy-file").textContent = pol.file ? pol.file.split(/[\\/]/).pop() : "default policy";
    $("mx-policy").innerHTML =
      '<div><h3>Deny</h3><div class="pills">' + pills(pol.deny, "deny") + "</div>" +
      "<h3 style=\"margin-top:12px\">Allow only</h3><div class=\"pills\">" + pills(pol.allow, "allow") + "</div></div>" +
      "<div><h3>Rules</h3><p>Unknown license: <b>" + (pol.fail_on_unknown ? "error" : "warning") + "</b></p>" +
      "<p>Conditional compatibility: <b>" + (pol.fail_on_conditional ? "error" : "warning") + "</b></p>" +
      "<p>Exit status of <code>licensemap check</code>: <b>" + (state.errors ? "3 (fails)" : "0 (passes)") + "</b></p></div>" +
      "<div><h3>Exceptions</h3>" + (pol.exceptions.length ? pol.exceptions.map(function (x) {
        return '<p><span class="pill">' + esc(x.package) + "</span><br>" + esc(x.reason) + "</p>";
      }).join("") : '<p class="muted">none</p>') + "</div>";
  }

  function renderNote() {
    var parts = ui.cell.split("|");
    var cell = null;
    state.matrix.rows.forEach(function (row) {
      row.forEach(function (c) { if (c.project === parts[0] && c.dep === parts[1]) cell = c; });
    });
    if (!cell) return;
    var ids = state.cells[ui.cell] || [];
    var mine = parts[0] === projectColumn();
    $("mx-note").innerHTML = '<span class="eyebrow">' + esc(CAT_LABEL[parts[1]]) + " dependency in a " + esc(CAT_LABEL[parts[0]].toLowerCase()) + " project</span>" +
      "<h3>" + lvWord(cell.verdict.level) + "</h3><p>" + esc(cell.verdict.reason) + "</p>" +
      (mine ? (ids.length ? '<span class="eyebrow">In this project</span><ul>' + ids.map(function (id) {
        var p = pkgs[id];
        return '<li><a data-id="' + esc(id) + '">' + esc(p ? p.name : id) + "</a> " + esc(p ? p.license : "") + "</li>";
      }).join("") + "</ul>" : '<p class="muted">No dependency of this project falls in this cell.</p>') :
        '<p class="muted">Judged with ' + esc(parts[1] === "unknown" ? "an unidentified license" : "a representative license") + "; your project uses the highlighted column.</p>");
  }

  $("matrix").addEventListener("click", function (e) {
    var c = e.target.closest("[data-key]");
    if (!c) return;
    ui.cell = c.dataset.key;
    renderMatrix();
  });

  // ---- sbom ------------------------------------------------------------------
  function renderSBOM() {
    var n = state.packages.length;
    var rels = state.packages.reduce(function (a, p) { return a + (p.requires ? p.requires.length : 0); }, 0) +
      state.roots.reduce(function (a, r) { return a + r.requires.length; }, 0);
    var known = state.packages.filter(function (p) { return p.license !== "unknown"; }).length;
    var facts = function (a, b, c) {
      return "<dt>packages</dt><dd>" + a + "</dd><dt>relationships</dt><dd>" + b + "</dd><dt>licensed</dt><dd>" + c + "</dd>";
    };
    $("sbom-spdx-facts").innerHTML = facts(n + 1, rels + 1, known);
    $("sbom-cdx-facts").innerHTML = facts(n, rels, known);
    var q = "&token=" + encodeURIComponent(token) + "&download=1";
    $("dl-spdx").href = "api/sbom?format=spdx" + q;
    $("dl-cdx").href = "api/sbom?format=cyclonedx" + q;
  }

  function highlight(json) {
    return esc(json).replace(/(&quot;[^&]*?&quot;)(\s*:)?|\b(true|false|null|-?\d+(?:\.\d+)?)\b/g, function (m, str, colon, lit) {
      if (str) return colon ? '<span class="k">' + str + "</span>" + colon : '<span class="s">' + str + "</span>";
      return '<span class="n">' + lit + "</span>";
    });
  }

  function loadPreview(fmt) {
    ui.preview = fmt;
    document.querySelectorAll("[data-preview]").forEach(function (b) { b.classList.toggle("on", b.dataset.preview === fmt); });
    $("sbom-preview-title").textContent = fmt === "spdx" ? "Preview: SPDX 2.3 JSON" : "Preview: CycloneDX 1.5 JSON";
    api("api/sbom?format=" + fmt).then(function (r) { return r.text(); }).then(function (txt) {
      var lines = txt.split("\n");
      $("sbom-preview-size").textContent = lines.length + " lines, " + (txt.length / 1024).toFixed(1) + " KiB";
      var shown = lines.slice(0, 90).join("\n") + (lines.length > 90 ? "\n  ..." : "");
      $("sbom-preview").innerHTML = highlight(shown);
    }).catch(function (e) { $("sbom-preview").textContent = e.message; });
  }
  document.querySelectorAll("[data-preview]").forEach(function (b) {
    b.addEventListener("click", function () { loadPreview(b.dataset.preview); });
  });

  // ---- drawer ------------------------------------------------------------
  function openDrawer(id) {
    var p = pkgs[id];
    if (!p) return;
    $("tooltip").hidden = true;
    var c = catOf(p.category);
    var finds = state.findings.filter(function (f) { return f.package === id; });
    var reqs = (p.requires || []).map(function (r) {
      return '<a data-id="' + esc(r) + '">' + esc(pkgs[r] ? pkgs[r].name : r) + "</a>";
    }).join("");
    $("drawer-body").innerHTML =
      '<span class="eyebrow">' + esc(p.ecosystem) + " package · " + (p.direct ? "direct" : "transitive, level " + p.depth) + (p.dev ? " · dev" : "") + "</span>" +
      "<h2>" + esc(p.name) + '</h2><span class="dver">' + esc(p.version) + "</span>" +
      '<div class="verdict-box ' + p.verdict.level + '"><span class="eyebrow">Against ' + esc(state.project_license || "a closed-source project") + "</span>" +
      "<div>" + lvWord(p.verdict.level) + (p.verdict.chosen ? ' <span class="muted small">using ' + esc(p.verdict.chosen) + "</span>" : "") + "</div><p>" + esc(p.verdict.reason) + "</p></div>" +
      "<dl><dt>License</dt><dd><span class=\"lic c-" + c + '">' + esc(p.license) + "</span></dd>" +
      "<dt>Category</dt><dd>" + catTag(c) + "</dd>" +
      (p.declared && p.declared !== p.license ? "<dt>Declared</dt><dd class=\"mono\">" + esc(p.declared) + "</dd>" : "") +
      "<dt>Source</dt><dd>" + esc(p.source) + "</dd>" +
      "<dt>Confidence</dt><dd><span class=\"meter" + (p.confidence < 0.9 ? " low" : "") + '"><i style="width:' + Math.round(p.confidence * 100) + '%"></i></span>' + Math.round(p.confidence * 100) + "%</dd>" +
      (p.license_file ? "<dt>File</dt><dd class=\"mono\">" + esc(p.license_file) + "</dd>" : "") +
      "<dt>purl</dt><dd class=\"mono\">" + esc(p.purl) + "</dd>" +
      "<dt>Path</dt><dd><div class=\"crumbs\">" + (p.path || []).map(function (x) { return "<span>" + esc(x) + "</span>"; }).join("") + "</div></dd>" +
      (reqs ? "<dt>Requires</dt><dd><div class=\"req-list\">" + reqs + "</div></dd>" : "") +
      "</dl>" +
      (finds.length ? '<span class="eyebrow">Findings</span><ul class="findings" style="margin-top:8px">' + finds.map(function (f) {
        return '<li class="finding">' + sevTag(f.severity) + '<span class="f-name">' + esc(f.rule) + '</span><span></span><span class="f-msg">' + esc(f.message) + "</span></li>";
      }).join("") + "</ul>" : "");
    $("drawer").classList.add("open");
    $("drawer").setAttribute("aria-hidden", "false");
  }
  function closeDrawer() {
    $("drawer").classList.remove("open");
    $("drawer").setAttribute("aria-hidden", "true");
  }
  $("drawer-close").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") closeDrawer(); });
  document.addEventListener("click", function (e) {
    var t = e.target.closest("[data-id]");
    if (t && !t.closest("#tree-svg") && pkgs[t.dataset.id]) {
      openDrawer(t.dataset.id);
    }
  });

  route();
  load().then(connect);
})();
