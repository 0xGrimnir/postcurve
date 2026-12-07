// PostCurve hero: points begin on an elliptic curve (y² = x³ − x + 1) and
// resolve into a rotating three-dimensional lattice, with one basis highlighted.
// Plain canvas 2D, no dependencies. Static frame when reduced motion is preferred.
(function () {
  "use strict";
  var canvas = document.getElementById("lattice");
  if (!canvas || !canvas.getContext) return;
  var ctx = canvas.getContext("2d");
  var reduce = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;

  var N = 6, S = 1;                       // 6×6×6 lattice, unit spacing
  var half = (N - 1) / 2;
  var pts = [], edges = [], basis = [];

  // Lattice positions, slightly sheared so it reads as a lattice rather than a cube grid.
  for (var i = 0; i < N; i++) for (var j = 0; j < N; j++) for (var k = 0; k < N; k++) {
    var x = (i - half) * S + (j - half) * 0.18;
    var y = (j - half) * S;
    var z = (k - half) * S + (i - half) * 0.12;
    pts.push({ lx: x, ly: y, lz: z, cx: 0, cy: 0, cz: 0, i: i, j: j, k: k });
  }
  function idx(i, j, k) { return (i * N + j) * N + k; }
  for (i = 0; i < N; i++) for (j = 0; j < N; j++) for (k = 0; k < N; k++) {
    if (i + 1 < N) edges.push([idx(i, j, k), idx(i + 1, j, k)]);
    if (j + 1 < N) edges.push([idx(i, j, k), idx(i, j + 1, k)]);
    if (k + 1 < N) edges.push([idx(i, j, k), idx(i, j, k + 1)]);
  }
  var o = idx(1, 1, 1);
  basis = [[o, idx(2, 1, 1)], [o, idx(1, 2, 1)], [o, idx(1, 1, 2)]];

  // Curve positions: walk the lower branch right-to-left, then the upper branch left-to-right.
  var x0 = -1.3247, x1 = 2.15, M = pts.length, halfM = Math.floor(M / 2);
  for (var n = 0; n < M; n++) {
    var t, sgn;
    if (n < halfM) { t = 1 - n / (halfM - 1); sgn = -1; } else { t = (n - halfM) / (M - halfM - 1); sgn = 1; }
    var cx = x0 + (x1 - x0) * Math.pow(t, 1.6);
    var cy = Math.sqrt(Math.max(0, cx * cx * cx - cx + 1)) * sgn;
    var p = pts[n];
    p.cx = (cx - 0.3) * 1.55; p.cy = -cy * 1.1; p.cz = Math.sin(n * 0.21) * 0.35;
  }
  // Shuffle which lattice site each curve point travels to, so the morph reads as a reorganisation.
  var order = pts.map(function (_, q) { return q; });
  var seed = 7;
  function rnd() { seed = (seed * 16807) % 2147483647; return seed / 2147483647; }
  for (n = order.length - 1; n > 0; n--) { var r = Math.floor(rnd() * (n + 1)); var tmp = order[n]; order[n] = order[r]; order[r] = tmp; }
  var curveOf = pts.map(function (p) { return { x: p.cx, y: p.cy, z: p.cz }; });
  pts.forEach(function (p, q) { var c = curveOf[order[q]]; p.cx = c.x; p.cy = c.y; p.cz = c.z; p.delay = rnd() * 0.35; });

  var W = 0, H = 0, dpr = 1, cxPx = 0, cyPx = 0, scale = 1;
  function resize() {
    var rect = canvas.getBoundingClientRect();
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = rect.width; H = rect.height;
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var wide = W > 820;
    cxPx = wide ? W * 0.7 : W * 0.5;
    cyPx = wide ? H * 0.5 : H * 0.3;
    scale = Math.min(wide ? W * 0.046 : W * 0.08, H * 0.075);
  }
  resize();
  window.addEventListener("resize", function () { resize(); if (reduce) requestAnimationFrame(frame); });

  var tx = 0, ty = 0, px = 0, py = 0;
  window.addEventListener("pointermove", function (e) {
    tx = (e.clientX / window.innerWidth - 0.5) * 0.5;
    ty = (e.clientY / window.innerHeight - 0.5) * 0.3;
  }, { passive: true });

  function ease(t) { return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2; }
  var DRAW = 0.9, MORPH_AT = 1.0, MORPH = 1.9;
  var start = performance.now(), running = true, visible = true, proj = new Array(M);

  function frame(now) {
    var t = reduce ? 99 : (now - start) / 1000;
    px += (tx - px) * 0.04; py += (ty - py) * 0.04;
    var rotY = (reduce ? 0.6 : 0.6 + t * 0.085) + px, rotX = -0.38 + py;
    var sy = Math.sin(rotY), cyy = Math.cos(rotY), sx = Math.sin(rotX), cxx = Math.cos(rotX);
    ctx.clearRect(0, 0, W, H);

    var morphAll = Math.min(1, Math.max(0, (t - MORPH_AT) / MORPH));
    for (var q = 0; q < M; q++) {
      var p = pts[q];
      var m = ease(Math.min(1, Math.max(0, (morphAll - p.delay * 0.6) / (1 - p.delay * 0.6))));
      // The curve itself stays flat-on to the viewer; rotation grows as it becomes a lattice.
      var x = p.cx + (p.lx - p.cx) * m, y = p.cy + (p.ly - p.cy) * m, z = p.cz + (p.lz - p.cz) * m;
      var ry = rotY * m, sry = Math.sin(ry), cry = Math.cos(ry), rx = rotX * m, srx = Math.sin(rx), crx = Math.cos(rx);
      var X = x * cry + z * sry, Z = -x * sry + z * cry;
      var Y = y * crx - Z * srx; Z = y * srx + Z * crx;
      var f = 9 / (9 + Z);
      var appear = Math.min(1, Math.max(0, (t - (q / M) * DRAW) / 0.25));
      proj[q] = { x: cxPx + X * scale * f, y: cyPx + Y * scale * f, z: Z, f: f, a: appear, m: m };
    }
    var settled = ease(Math.min(1, Math.max(0, (t - MORPH_AT - MORPH * 0.55) / (MORPH * 0.6))));

    // Edges
    if (settled > 0) {
      ctx.lineWidth = 1;
      for (var e = 0; e < edges.length; e++) {
        var a = proj[edges[e][0]], b = proj[edges[e][1]];
        var depth = 1 - ((a.z + b.z) / 2 + 4) / 8;
        ctx.strokeStyle = "rgba(236,235,230," + (0.03 + 0.13 * Math.max(0, depth)) * settled + ")";
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
      ctx.lineWidth = 1.6;
      for (e = 0; e < basis.length; e++) {
        a = proj[basis[e][0]]; b = proj[basis[e][1]];
        ctx.strokeStyle = "rgba(236,235,230," + 0.85 * settled + ")";
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
    }
    // Points, far to near
    var orderZ = proj.map(function (_, q) { return q; }).sort(function (i1, i2) { return proj[i2].z - proj[i1].z; });
    for (var s = 0; s < orderZ.length; s++) {
      var pp = proj[orderZ[s]];
      var d = Math.max(0, Math.min(1, 1 - (pp.z + 4) / 8));
      var rad = (0.7 + 1.7 * d) * pp.f;
      ctx.fillStyle = "rgba(236,235,230," + (0.18 + 0.72 * d) * pp.a + ")";
      ctx.beginPath(); ctx.arc(pp.x, pp.y, rad, 0, Math.PI * 2); ctx.fill();
    }
    if (!reduce && running && visible) requestAnimationFrame(frame);
  }

  if ("IntersectionObserver" in window) {
    new IntersectionObserver(function (entries) {
      var was = visible; visible = entries[0].isIntersecting;
      if (visible && !was && !reduce) requestAnimationFrame(frame);
    }).observe(canvas);
  }
  document.addEventListener("visibilitychange", function () {
    var was = running; running = !document.hidden;
    if (running && !was && !reduce) requestAnimationFrame(frame);
  });
  requestAnimationFrame(frame);
})();
