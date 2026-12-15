// The signature view: a horizontal dependency tree whose branches take the
// colour of the license they lead to. Branches that end in a policy error
// pulse; the problem node itself sends out a ripple.
(function () {
  "use strict";

  var NS = "http://www.w3.org/2000/svg";
  var ROW = 30;
  var COL0 = 56;   // x of the project seal
  var COL1 = 175;  // gap from the project to the manifests
  var COLW = 262;  // gap between dependency levels
  var TOP = 64;

  function el(name, attrs, parent) {
    var e = document.createElementNS(NS, name);
    for (var k in attrs) {
      if (Object.prototype.hasOwnProperty.call(attrs, k)) e.setAttribute(k, attrs[k]);
    }
    if (parent) parent.appendChild(e);
    return e;
  }

  function catVar(cat) {
    return "var(--c-" + (cat || "unknown") + ")";
  }

  // copy builds the visible tree: ecosystem filter, problem-only pruning,
  // and hot/warm flags from the package severities.
  function copy(node, depth, pkgs, opts) {
    var p = pkgs[node.id];
    var n = {
      id: node.id, name: node.name, version: node.version || "", license: node.license || "",
      category: node.category || (depth < 2 ? "" : "unknown"), repeated: !!node.repeated,
      depth: depth, sev: p ? p.severity || "" : "", children: []
    };
    var kids = node.children || [];
    for (var i = 0; i < kids.length; i++) {
      if (depth === 0 && opts.eco && kids[i].id !== "root/" + opts.eco) continue;
      var c = copy(kids[i], depth + 1, pkgs, opts);
      if (c) n.children.push(c);
    }
    n.bad = n.sev === "error";
    n.warn = n.sev === "warning";
    n.hot = n.bad;
    n.warm = n.warn;
    for (var j = 0; j < n.children.length; j++) {
      if (n.children[j].hot) n.hot = true;
      if (n.children[j].warm) n.warm = true;
    }
    if (opts.problemsOnly && depth >= 2 && !n.hot && !n.warm) return null;
    return n;
  }

  function layout(root) {
    var row = 0;
    var maxDepth = 0;
    var nodes = [];
    (function walk(n) {
      if (n.depth > maxDepth) maxDepth = n.depth;
      n.x = n.depth === 0 ? COL0 : COL0 + COL1 + (n.depth - 1) * COLW;
      nodes.push(n);
      if (!n.children.length) {
        n.y = TOP + row * ROW;
        row++;
        return;
      }
      // A parent sits level with its first child and carries its label
      // above that line, so it gets a little headroom.
      if (n.depth >= 1 && row > 0) row += 0.55;
      for (var i = 0; i < n.children.length; i++) walk(n.children[i]);
      n.y = n.depth === 0
        ? (n.children[0].y + n.children[n.children.length - 1].y) / 2
        : n.children[0].y;
    })(root);
    return { nodes: nodes, rows: Math.max(row, 1), maxDepth: maxDepth };
  }

  function curve(a, b) {
    var x1 = a.x + (a.depth === 0 ? 12 : 7);
    var x2 = b.x - 7;
    var dx = (x2 - x1) * 0.55;
    return "M" + x1 + " " + a.y + " C" + (x1 + dx) + " " + a.y + " " + (x2 - dx) + " " + b.y + " " + x2 + " " + b.y;
  }

  function label(n) {
    if (n.depth === 0) return { main: n.name, ver: "", lic: n.license || "no license" };
    if (n.depth === 1) return { main: n.name, ver: n.version, lic: "" };
    return { main: n.name, ver: n.version, lic: n.license };
  }

  // render draws the tree into svg. opts: eco, hidden (category -> true),
  // problemsOnly, onSelect(id), onHover(id, event) / onHover(null).
  function render(svg, tree, pkgs, opts) {
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    if (!tree) return 0;
    var root = copy(tree, 0, pkgs, opts);
    var lay = layout(root);
    var width = COL0 + COL1 + Math.max(lay.maxDepth - 1, 0) * COLW + 300;
    var height = TOP + lay.rows * ROW + 10;
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);
    svg.setAttribute("width", width);
    svg.setAttribute("height", height);

    var heads = ["Project", "Manifest", "Direct", "Transitive", "Level 3", "Level 4", "Level 5"];
    for (var d = 0; d <= lay.maxDepth; d++) {
      var hx = d === 0 ? COL0 : COL0 + COL1 + (d - 1) * COLW;
      var t = el("text", { x: hx - 6, y: 20, "class": "col-label" }, svg);
      t.textContent = heads[d] || "Level " + (d - 1);
    }

    var edges = el("g", {}, svg);
    var nodesG = el("g", {}, svg);
    var hidden = opts.hidden || {};
    var count = 0;

    lay.nodes.forEach(function (n) {
      n.children.forEach(function (c) {
        var cls = "edge";
        if (c.hot) cls += " hot-path" + (c.bad ? " end" : "");
        if (c.depth >= 2 && hidden[c.category]) cls += " dim";
        var g = el("g", { "class": cls, style: "--cat:" + (c.depth >= 2 ? catVar(c.category) : "var(--ink-faint)") }, edges);
        var dpath = curve(n, c);
        el("path", { d: dpath, "class": "halo" }, g);
        var br = el("path", { d: dpath, "class": "br", "stroke-width": Math.max(1.2, 3.2 - c.depth * 0.45) }, g);
        if (!c.hot) {
          var len = br.getTotalLength ? Math.ceil(br.getTotalLength()) + 2 : 400;
          br.setAttribute("class", "br draw");
          br.style.setProperty("--len", len);
          br.style.setProperty("--delay", (c.depth * 0.16) + "s");
        }
      });
    });

    lay.nodes.forEach(function (n) {
      var cls = "node";
      if (n.depth === 0) cls += " project";
      else if (n.depth === 1) cls += " root";
      if (n.bad) cls += " bad";
      else if (n.warn) cls += " bad warn";
      if (n.repeated) cls += " repeated";
      if (n.depth >= 2 && hidden[n.category]) cls += " dim";
      var g = el("g", {
        "class": cls,
        transform: "translate(" + n.x + "," + n.y + ")",
        style: "--cat:" + (n.depth >= 2 ? catVar(n.category) : "var(--ink)"),
        "data-id": n.id,
        tabindex: n.depth >= 2 ? "0" : "-1"
      }, nodesG);
      if (n.depth === 0) el("circle", { r: 17, "class": "seal" }, g);
      el("circle", { r: 7, "class": "ring" }, g);
      el("circle", { r: n.depth === 1 ? 6.5 : 6, "class": "body" }, g);
      var lb = label(n);
      var leaf = !n.children.length;
      var tx = leaf ? 12 : (n.depth === 0 ? -24 : -4);
      var ty = leaf ? 4 : (n.depth === 0 ? -26 : -11);
      var text = el("text", { x: tx, y: ty }, g);
      text.appendChild(document.createTextNode(lb.main));
      if (lb.ver) {
        var v = el("tspan", { "class": "ver", dx: 6 }, text);
        v.textContent = lb.ver;
      }
      if (lb.lic) {
        var l = el("tspan", { "class": "lic", dx: 8 }, text);
        l.textContent = lb.lic + (n.repeated ? "  (shared)" : "");
      }
      if (n.depth >= 2) {
        count++;
        g.addEventListener("click", function () { if (opts.onSelect) opts.onSelect(n.id); });
        g.addEventListener("keydown", function (e) {
          if ((e.key === "Enter" || e.key === " ") && opts.onSelect) { e.preventDefault(); opts.onSelect(n.id); }
        });
        g.addEventListener("mousemove", function (e) { if (opts.onHover) opts.onHover(n.id, e); });
        g.addEventListener("mouseleave", function () { if (opts.onHover) opts.onHover(null); });
      }
    });
    return count;
  }

  window.LMTree = { render: render };
})();
