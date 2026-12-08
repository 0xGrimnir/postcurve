(function () {
  "use strict";
  var cfg = window.CC_CONFIG || {};
  var API = (cfg.apiBase || "").replace(/\/$/, "");
  var SITE = (cfg.siteUrl || location.origin).replace(/\/$/, "");
  var DEADLINE = Date.UTC(2027, 2, 15);

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function rich(s) { return esc(s).replace(/`([^`]+)`/g, "<code>$1</code>"); }
  function plural(n, w) { return n + " " + w + (n === 1 ? "" : "s"); }
  function ago(ms) {
    var m = Math.round(ms / 60000);
    if (m < 1) return "moments ago";
    if (m < 60) return plural(m, "minute") + " ago";
    var h = Math.round(m / 60);
    if (h < 48) return plural(h, "hour") + " ago";
    return plural(Math.round(h / 24), "day") + " ago";
  }

  var dl = $("days-left");
  if (dl) {
    var days = Math.ceil((DEADLINE - Date.now()) / 86400000);
    dl.textContent = days > 0 ? plural(days, "day") + " to go" : "";
  }

  var out = $("result"), err = $("form-error");
  function setError(m) { err.textContent = m || ""; err.hidden = !m; }
  function busy(btn, on, label) {
    btn.disabled = on;
    btn.innerHTML = on ? '<span class="spinner" aria-hidden="true"></span>' + esc(label) : esc(label);
  }
  function api(path, opts) {
    return fetch(API + path, opts).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) throw new Error(j.error || "Something went wrong. Try again.");
        return j;
      });
    }, function () { throw new Error("We couldn't reach the checker. Check your connection and try again."); });
  }
  // Live progress: the API streams newline-delimited JSON steps when asked with stream=1.
  // Falls back to a plain JSON response from older API versions.
  function streamApi(path, onStep) {
    var url = API + path + (path.indexOf("?") >= 0 ? "&" : "?") + "stream=1";
    return fetch(url).then(function (r) {
      var ct = r.headers.get("content-type") || "";
      if (!r.ok || ct.indexOf("ndjson") < 0) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          if (!r.ok) throw new Error(j.error || "Something went wrong. Try again.");
          return j;
        });
      }
      var result = null, buf = "";
      function handle(line) {
        if (!line.trim()) return;
        var ev = JSON.parse(line);
        if (ev.event === "step" && onStep) onStep(ev.step, ev.detail);
        else if (ev.event === "result") result = ev.result;
        else if (ev.event === "error") throw new Error(ev.error || "The check failed.");
      }
      function finish() {
        handle(buf);
        if (!result) throw new Error("The check ended early. Try again.");
        return result;
      }
      if (!r.body || !r.body.getReader) return r.text().then(function (t) { buf = ""; t.split("\n").forEach(handle); return finish(); });
      var reader = r.body.getReader(), dec = new TextDecoder();
      function pump() {
        return reader.read().then(function (x) {
          if (x.done) return finish();
          buf += dec.decode(x.value, { stream: true });
          var lines = buf.split("\n");
          buf = lines.pop();
          lines.forEach(handle);
          return pump();
        });
      }
      return pump();
    }, function () { throw new Error("We couldn't reach the checker. Check your connection and try again."); });
  }
  function scrollToResult() {
    out.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  }
  function setParam(k, v) {
    var u = new URL(location.href);
    ["host", "find"].forEach(function (p) { u.searchParams.delete(p); });
    if (v) u.searchParams.set(k, v);
    history.replaceState(null, "", u);
  }

  /* ---------- Saved history (this browser only) ---------- */
  function load(key, def) { try { var v = JSON.parse(localStorage.getItem(key)); return v == null ? def : v; } catch (e) { return def; } }
  function save(key, v) { try { localStorage.setItem(key, JSON.stringify(v)); } catch (e) { /* storage unavailable */ } }
  function remember(host, snap) {
    var hist = load("pc-history", {});
    hist[host] = snap;
    var keys = Object.keys(hist).sort(function (a, b) { return hist[b].at - hist[a].at; });
    keys.slice(40).forEach(function (k) { delete hist[k]; });
    save("pc-history", hist);
    var recent = load("pc-recent", []).filter(function (h) { return h !== host; });
    recent.unshift(host);
    save("pc-recent", recent.slice(0, 8));
    renderRecent();
  }
  function snapshotOf(r) {
    return {
      at: Date.now(), verdict: r.verdict, p256CA: r.p256CA, hybridPQ: r.hybridPQ,
      leafKey: r.servedChain && r.servedChain[0] ? r.servedChain[0].keyType : (r.leafKey || ""),
      findings: (r.findings || []).map(function (f) { return { id: f.id, severity: f.severity, title: f.title }; })
    };
  }
  function renderRecent() {
    var box = $("recent");
    if (!box) return;
    var hist = load("pc-history", {}), recent = load("pc-recent", []);
    if (!recent.length) { box.hidden = true; box.innerHTML = ""; return; }
    box.innerHTML = "<span>Recent</span>" + recent.map(function (h) {
      var v = (hist[h] && hist[h].verdict) || "";
      return '<button type="button" data-host="' + esc(h) + '"><i class="' + esc(v) + '" aria-hidden="true"></i>' + esc(h) + "</button>";
    }).join("") + '<button type="button" data-clear="1" aria-label="Clear recent checks">Clear</button>';
    box.hidden = false;
  }
  if ($("recent")) {
    $("recent").addEventListener("click", function (e) {
      var b = e.target.closest("button");
      if (!b) return;
      if (b.getAttribute("data-clear")) { save("pc-recent", []); save("pc-history", {}); renderRecent(); return; }
      $("host").value = b.getAttribute("data-host");
      runOne($("host").value, true);
    });
    renderRecent();
  }

  /* ---------- Tabs ---------- */
  var tabs = ["one", "bulk", "find", "chain", "keys"];
  function selectTab(name, focus) {
    tabs.forEach(function (t) {
      var b = $("tab-" + t), p = $("panel-" + t), on = t === name;
      b.setAttribute("aria-selected", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
      p.hidden = !on;
      if (on && focus) b.focus();
    });
    setError("");
  }
  tabs.forEach(function (t, i) {
    var b = $("tab-" + t);
    b.addEventListener("click", function () { selectTab(t); });
    b.addEventListener("keydown", function (e) {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        selectTab(tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length], true);
        e.preventDefault();
      }
    });
  });

  /* ---------- Glossary hints ---------- */
  var TERMS = [
    ["ECDSA P-256", "p-256", "The elliptic curve Windows, Chrome and Edge stop trusting in CA certificates in 2027."],
    ["HelloRetryRequest", "hrr", "The server asks the browser to start the handshake again with a different key share."],
    ["CAA", "caa", "DNS records listing which certificate authorities may issue certificates for a domain."],
    ["DKIM", "dkim", "Signatures that prove an email came from your domain."],
    ["CBOM", "cbom", "Cryptographic bill of materials: an inventory of algorithms, keys and certificates."],
    ["HTTP/3", "quic", "HTTP over QUIC, on UDP port 443. It has its own TLS handshake."],
    ["IKEv2", "ikev2", "The key exchange protocol most IPsec VPNs use."],
    ["WebView2", "webview2", "The Edge engine Windows apps embed; it follows Edge's certificate rules."],
    ["X25519MLKEM768", "x25519mlkem768", "Hybrid post-quantum key exchange: classical X25519 plus ML-KEM-768."],
    ["Certificate Transparency", "ct", "Public logs of every certificate publicly trusted CAs issue."],
    ["algorithm 13", "dnssec-13", "DNSSEC signatures made with ECDSA P-256."],
    ["root store", "root-store", "The list of root certificates a browser or system trusts."],
    ["CNSA 1.0", "cnsa", "NSA suite: ECDSA P-384, RSA-3072+, SHA-384, AES-256."],
    ["intermediate", "intermediate", "A CA certificate between your certificate and a root."],
    ["post-quantum", "pqc", "Cryptography designed to resist attacks by quantum computers."],
    ["RSA-3072", "rsa-3072", "RSA with a 3072-bit key: the CNSA 1.0 minimum."],
    ["STARTTLS", "starttls", "Upgrades a mail connection to TLS."],
    ["ML-KEM", "ml-kem", "NIST's post-quantum key exchange standard (FIPS 203)."],
    ["ES256", "es256", "Login-token signatures made with ECDSA P-256."],
    ["P-384", "p-384", "The larger NIST curve; a common replacement for P-256."],
    ["P-256", "p-256", "The elliptic curve Windows, Chrome and Edge stop trusting in CA certificates in 2027."]
  ];
  var termRe = new RegExp("(^|[^\\w-])(" + TERMS.map(function (t) { return t[0].replace(/[.*+?^${}()|[\]\\-]/g, "\\$&"); }).join("|") + ")(?![\\w-])", "gi");
  function termFor(word) {
    var w = word.toLowerCase();
    for (var i = 0; i < TERMS.length; i++) if (TERMS[i][0].toLowerCase() === w) return TERMS[i];
    return null;
  }
  // Links the first mention of each glossary term in an HTML fragment, skipping tags, code and links.
  function glossify(htmlStr, used) {
    used = used || {};
    var skip = 0;
    return htmlStr.split(/(<[^>]+>)/).map(function (part) {
      if (part.charAt(0) === "<") {
        if (/^<(code|a)\b/i.test(part)) skip++;
        else if (/^<\/(code|a)>/i.test(part)) skip = Math.max(0, skip - 1);
        return part;
      }
      if (skip) return part;
      return part.replace(termRe, function (m, pre, word) {
        var t = termFor(word);
        if (!t || used[t[1]]) return m;
        used[t[1]] = true;
        return pre + '<a class="term" href="/glossary/#' + t[1] + '" title="' + esc(t[2]) + '">' + word + "</a>";
      });
    }).join("");
  }

  /* ---------- One domain ---------- */
  var headline = { fail: "Action needed.", warn: "Ready, with upgrades.", pass: "Ready.", error: "Couldn't check." };
  var sevRank = { fail: 0, warn: 1, info: 2, pass: 3 };
  var lastOne = null, lastDomain = null, lastKind = "one";

  var STEPS = [
    ["resolve", "Finding the server"],
    ["handshake", "TLS handshake"],
    ["chain", "Reading the certificate chain"],
    ["pq", "Testing post-quantum key exchange"],
    ["extras", "TLS versions, key-exchange groups and HTTP/3"]
  ];
  function progressHTML(host) {
    return '<h2 class="progress-title">Checking ' + esc(host) + "</h2>" +
      '<ol class="progress" id="progress">' + STEPS.map(function (s, i) {
        return '<li data-step="' + s[0] + '" class="' + (i === 0 ? "active" : "") + '"><span class="st" aria-hidden="true"></span><span>' + esc(s[1]) + '</span><span class="dt"></span></li>';
      }).join("") + "</ol>";
  }
  function markStep(listId, step, detail, status) {
    var list = $(listId);
    if (!list) return;
    var li = list.querySelector('[data-step="' + step + '"]');
    if (!li) return;
    li.className = "done";
    li.querySelector(".dt").textContent = detail || "";
    if (status) li.querySelector(".st").outerHTML = '<span class="mark ' + esc(status) + '" aria-hidden="true" style="margin:0;justify-self:center"></span>';
    var next = li.nextElementSibling;
    while (next && next.className === "done") next = next.nextElementSibling;
    if (next && listId === "progress") next.className = "active";
  }

  function chainHTML(r) {
    var path = (r.trustPaths && r.trustPaths[0]) || r.servedChain || [];
    if (!path.length) return "";
    var served = {};
    (r.servedChain || []).forEach(function (c) { served[c.sha256] = true; });
    var used = {};
    var items = path.map(function (c, i) {
      var caBad = i > 0 && c.isP256, mine = i === 0 && c.isP256, isRoot = i > 0 && (c.selfSigned || i === path.length - 1);
      var role = i === 0 ? "Your certificate" : (c.selfSigned || i === path.length - 1 ? "Root CA" : "Intermediate CA");
      if (i > 0 && !served[c.sha256]) role += ", from the browser's root store";
      var flag = caBad ? '<p class="flag">' + glossify(isRoot ? "P-256 root. Windows stops trusting it on 23 February 2027; Chrome and Edge on 15 March 2027." : "P-256 CA key. Chrome and Edge stop trusting this on 15 March 2027.", used) + "</p>"
        : mine ? '<p class="flag">P-256 key on your own certificate. Allowed, but worth replacing.</p>' : "";
      return '<li class="link' + (caBad ? " bad" : "") + (mine ? " mine-p256" : "") + '"><span class="node" aria-hidden="true"></span>' +
        '<p class="role">' + esc(role) + "</p><p class=\"name\">" + esc(c.subject) + "</p>" +
        '<span class="key">' + esc(c.keyType) + "</span>" + flag + "</li>";
    }).join("");
    return '<div class="block"><div class="block-head"><h3>Chain of trust</h3><p>From your site to the root browsers trust</p></div><ol class="chain">' + items + "</ol></div>";
  }

  function findingsHTML(list, title, opts) {
    if (!list || !list.length) return "";
    opts = opts || {};
    var used = {};
    var sorted = list.slice().sort(function (a, b) { return sevRank[a.severity] - sevRank[b.severity]; });
    var rows = sorted.map(function (f) { return findingHTML(f, used, opts.hideFix && opts.hideFix[f.id]); }).join("");
    if (!title) return rows;
    return '<div class="block"><div class="block-head"><h3>' + esc(title) + "</h3>" + (opts.note ? "<p>" + esc(opts.note) + "</p>" : "") + "</div>" + rows + "</div>";
  }
  function findingHTML(f, used, fixBelow) {
    var fix = "";
    if (f.severity !== "pass" && f.fix && f.fix.length) {
      fix = fixBelow ? '<p class="hint" style="grid-column:2;margin-top:8px">Steps for your server are in <a href="#fixes">Fix it</a> below.</p>'
        : "<ul>" + f.fix.map(function (x) { return "<li>" + rich(x) + "</li>"; }).join("") + "</ul>";
    }
    return '<div class="finding"><span class="mark ' + esc(f.severity) + '" aria-hidden="true"></span><h4>' + glossify(rich(f.title), used) +
      "</h4><p>" + glossify(rich(f.detail), used) + "</p>" + fix + "</div>";
  }

  /* ---------- Since your last check ---------- */
  var FIXED_LABEL = {
    p256ca: "No longer chains to a P-256 CA", leafkey: "Your certificate key was upgraded",
    pqkex: "Post-quantum key exchange is on", trust: "The certificate is trusted again", expiry: "The certificate was renewed",
    winroot: "No longer ends at a P-256 root", h3: "HTTP/3 uses post-quantum key exchange", tlsold: "TLS 1.0 and 1.1 are off"
  };
  function diffHTML(prev, r) {
    if (!prev) return { html: "", fixedAll: false };
    var now = {}, before = {}, items = [];
    (r.findings || []).forEach(function (f) { now[f.id] = f; });
    (prev.findings || []).forEach(function (f) { before[f.id] = f; });
    var bad = function (f) { return f && (f.severity === "fail" || f.severity === "warn"); };
    var prevIssues = 0, fixed = 0;
    Object.keys(before).forEach(function (id) {
      if (!bad(before[id])) return;
      prevIssues++;
      if (!bad(now[id])) { fixed++; items.push(["fixed", "Fixed", FIXED_LABEL[id] || before[id].title]); }
    });
    Object.keys(now).forEach(function (id) {
      if (!bad(now[id])) return;
      if (bad(before[id])) items.push(["todo", "Still to do", now[id].title]);
      else items.push(["new", "New", now[id].title]);
    });
    var leaf = r.servedChain && r.servedChain[0] ? r.servedChain[0].keyType : "";
    if (prev.leafKey && leaf && prev.leafKey !== leaf && !(now.leafkey && before.leafkey && bad(before.leafkey) && !bad(now.leafkey))) {
      items.push(["same", "Changed", "Your key changed from " + prev.leafKey + " to " + leaf]);
    }
    var when = ago(Date.now() - prev.at);
    var html;
    if (!items.length) {
      html = '<p class="hint" style="margin:-36px 0 48px">No changes since your last check, ' + esc(when) + ".</p>";
    } else {
      var goal = prevIssues ? '<div class="goal"><div class="bar"><i style="width:' + Math.round(100 * fixed / prevIssues) + '%"></i></div><span>' +
        fixed + " of " + prevIssues + " fixed</span></div>" : "";
      html = '<div class="since"><h3>Since your last check</h3><p>Compared with ' + esc(when) + ".</p>" + goal + "<ul>" +
        items.map(function (it) { return '<li class="' + it[0] + '"><b>' + esc(it[1]) + "</b><span>" + rich(it[2]) + "</span></li>"; }).join("") + "</ul></div>";
    }
    return { html: html, fixedAll: prevIssues > 0 && fixed === prevIssues };
  }

  /* ---------- Fix it: per-server steps (from the API, one source for site, CLI and MCP) ---------- */
  var SERVERS = [["nginx", "nginx"], ["apache", "Apache"], ["caddy", "Caddy"], ["haproxy", "HAProxy"], ["iis", "IIS / Windows"], ["go", "Go"], ["node", "Node.js"],
    ["cloudflare", "Cloudflare"], ["cloudfront", "CloudFront"], ["acme", "certbot / acme.sh"]];
  var fixCache = {};
  function needsFor(r) {
    var n = { ca: false, key: false, pq: false };
    (r.findings || []).forEach(function (f) {
      var bad = f.severity === "fail" || f.severity === "warn";
      if (f.id === "p256ca" || f.id === "winroot") n.ca = n.ca || bad;
      if (f.id === "leafkey") n.key = n.key || bad;
      if (f.id === "pqkex" || f.id === "h3") n.pq = n.pq || bad;
    });
    return n;
  }
  function defaultServer(r, need) {
    var sv = (r.server || "").toLowerCase();
    if (r.cdn === "Cloudflare") return "cloudflare";
    if (r.cdn === "Amazon CloudFront") return "cloudfront";
    if (sv.indexOf("nginx") >= 0) return "nginx";
    if (sv.indexOf("apache") >= 0) return "apache";
    if (sv.indexOf("caddy") >= 0) return "caddy";
    if (sv.indexOf("microsoft-iis") >= 0) return "iis";
    return need.pq ? "nginx" : "acme";
  }
  function codeBox(code) {
    return '<div class="codebox"><pre><code>' + esc(code) + '</code></pre><button class="copy" type="button" data-act="copy-code">Copy</button></div>';
  }
  function loadFixPanel(id, host, need) {
    var panel = $("fix-panel");
    if (!panel) return;
    var key = [id, host, need.ca, need.key, need.pq].join("|");
    var show = function (steps) {
      if (!$("fix-panel")) return;
      $("fix-panel").innerHTML = steps.map(function (st) {
        return "<h4>" + esc(st.title) + "</h4><p>" + glossify(esc(st.text)) + "</p>" + (st.code ? codeBox(st.code) : "");
      }).join("");
    };
    if (fixCache[key]) { show(fixCache[key]); return; }
    panel.innerHTML = '<p class="pending">Loading steps…</p>';
    api("/api/fix?server=" + id + "&host=" + encodeURIComponent(host) + (need.ca ? "&ca=1" : "") + (need.key ? "&key=1" : "") + (need.pq ? "&pq=1" : ""))
      .then(function (j) { fixCache[key] = j.steps || []; show(fixCache[key]); })
      .catch(function (e) { if ($("fix-panel")) $("fix-panel").innerHTML = '<p class="pending">' + esc(e.message) + "</p>"; });
  }
  function fixFor(host, id) {
    var name = "";
    SERVERS.forEach(function (s) { if (s[0] === id) name = s[1]; });
    return "Steps for " + esc(host) + " on " + esc(name);
  }
  function fixesHTML(r, chainOnly) {
    var need = needsFor(r);
    if (chainOnly) need.pq = false;
    if (!need.ca && !need.key && !need.pq) return { html: "", need: need };
    var def = chainOnly ? "acme" : defaultServer(r, need);
    var detected = r.cdn || (r.server ? r.server.split("/")[0] : "");
    var tabsHtml = SERVERS.map(function (s) {
      var on = s[0] === def;
      return '<button role="tab" type="button" id="fixtab-' + s[0] + '" aria-selected="' + on + '" tabindex="' + (on ? 0 : -1) + '" data-fix="' + s[0] + '">' + esc(s[1]) +
        (on && detected && s[0] !== "acme" ? ' <span class="det">(detected)</span>' : "") + "</button>";
    }).join("");
    var html = '<div class="block fixes" id="fixes"><div class="block-head"><h3>Fix it</h3><p id="fix-for">' + fixFor(r.host, def) + "</p></div>" +
      '<div class="tabs" role="tablist" aria-label="Server type">' + tabsHtml + "</div>" +
      '<div class="fix-panel" role="tabpanel" id="fix-panel" aria-labelledby="fixtab-' + def + '"></div>' +
      '<p class="hint">Then press <b>Check again</b> at the top to confirm the fix.</p></div>';
    return { html: html, need: need, server: def };
  }

  /* ---------- Who will warn, and when ---------- */
  var PLATFORM_LABEL = { blocked: "Will warn", "at-risk": "At risk", ok: "Keeps trusting", unknown: "Unknown" };
  var PLATFORM_SEV = { blocked: "fail", "at-risk": "warn", ok: "pass", unknown: "info" };
  function fmtDate(iso) {
    var d = new Date(iso + "T00:00:00Z");
    return d.getUTCDate() + " " + ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"][d.getUTCMonth()] + " " + d.getUTCFullYear();
  }
  function platformsHTML(r) {
    if (!r.platforms || !r.platforms.length) return "";
    var rows = r.platforms.map(function (p) {
      var days = Math.ceil((Date.parse(p.date + "T00:00:00Z") - Date.now()) / 86400000);
      return '<tr><td><b>' + esc(p.name) + "</b>" + (p.note ? '<br><span class="hint" style="margin:0">' + esc(p.note) + "</span>" : "") + "</td>" +
        "<td>" + esc(fmtDate(p.date)) + (days > 0 ? '<br><span class="hint" style="margin:0">' + plural(days, "day") + "</span>" : "") + "</td>" +
        "<td>" + esc(p.rule) + "</td>" +
        '<td><span class="pill ' + (PLATFORM_SEV[p.status] || "") + '">' + esc(PLATFORM_LABEL[p.status] || p.status) + "</span></td></tr>";
    }).join("");
    return '<div class="block"><div class="block-head"><h3>Who will warn, and when</h3><p>The announced 2027 changes, for this chain</p></div>' +
      '<div class="table-wrap platforms"><table><thead><tr><th>Platform</th><th>Date</th><th>Rule</th><th>This site</th></tr></thead><tbody>' + rows + "</tbody></table></div></div>";
  }
  function connectionHTML(r) {
    var kv = [];
    if (r.tlsVersions && r.tlsVersions.length) kv.push(["Protocol versions", r.tlsVersions.join(", ")]);
    if (r.defaultGroup) kv.push(["A browser-style handshake gets", r.defaultGroup + (r.helloRetry ? " (after a HelloRetryRequest)" : "")]);
    if (r.groups && r.groups.length) kv.push(["Key exchange groups accepted", r.groups.join(", ")]);
    if (r.http3) {
      var h = r.http3;
      kv.push(["HTTP/3 (QUIC)", h.group ? h.group + (h.pq ? ", post-quantum" : "") : h.reached ? (h.closed || h.error || "answered") : (h.advertised ? "advertised, but no answer on UDP 443" : "not offered")]);
    }
    if (!kv.length) return "";
    return '<div class="block"><div class="block-head"><h3>Connection</h3><p>What your server accepts</p></div><dl class="kvlist">' +
      kv.map(function (x) { return "<div><dt>" + esc(x[0]) + "</dt><dd>" + glossify(esc(x[1])) + "</dd></div>"; }).join("") + "</dl></div>";
  }

  function badgeHTML(host) {
    var img = API + "/api/badge?host=" + encodeURIComponent(host);
    var link = SITE + "/?host=" + encodeURIComponent(host);
    var md = "[![PostCurve](" + img + ")](" + link + ")";
    return '<div class="block badge-block"><div class="block-head"><h3>Show it off</h3><p>A live badge for your README or site</p></div>' +
      '<div class="badge-row" style="padding-top:20px"><img src="' + esc(img) + '" alt="PostCurve status for ' + esc(host) + '" height="20">' +
      codeBox(md) + "</div></div>";
  }

  function exportButtons(kind) {
    return '<button class="linkbtn" type="button" data-act="copy-report" data-kind="' + kind + '">Copy report</button>' +
      '<button class="linkbtn" type="button" data-act="download-report" data-kind="' + kind + '">Download report (.md)</button>' +
      '<button class="linkbtn" type="button" data-act="print">Print or save as PDF</button>';
  }
  function proofButtons(host) {
    var q = "?host=" + encodeURIComponent(host);
    return '<a class="linkbtn" href="' + esc(API + "/api/cbom" + q) + '" download>Download CBOM</a>' +
      '<a class="linkbtn" href="' + esc(API + "/api/attest" + q) + '" download title="A copy of this result signed by PostCurve, which anyone can verify">Signed result</a>';
  }
  function printHead() {
    return '<p class="print-head">PostCurve report, generated ' + esc(new Date().toLocaleString()) + ". " + esc(SITE.replace(/^https?:\/\//, "")) + "</p>";
  }

  var DSECTIONS = [["dnssec", "DNSSEC"], ["caa", "CAA"], ["mail", "Mail servers"], ["dkim", "DKIM"], ["signing", "Login signing keys"],
    ["ssh", "SSH"], ["services", "Other TLS ports"], ["vpn", "VPN gateways"]];
  function renderOne(r, prev, opts) {
    opts = opts || {};
    var chainOnly = !!opts.chain;
    lastOne = r; lastDomain = null; lastKind = chainOnly ? "chain" : "one";
    var v = r.verdict || "error";
    var diff = v === "error" || chainOnly ? { html: "", fixedAll: false } : diffHTML(prev, r);
    var title = diff.fixedAll && v === "pass" ? "Fixed." : (headline[v] || headline.error);
    var meta = chainOnly ? "pasted chain" : [r.tlsVersion, r.cdn ? "served by " + r.cdn : (r.server ? r.server : "")].filter(Boolean).join("  ·  ");
    var fx = v === "error" ? { html: "", need: {} } : fixesHTML(r, chainOnly);
    var actions = chainOnly ? exportButtons("one") :
      '<button class="linkbtn" type="button" data-act="recheck" data-host="' + esc(r.host) + '">Check again</button>' +
      '<button class="linkbtn" type="button" data-act="copy-link">Copy link</button>' + (v !== "error" ? exportButtons("one") + proofButtons(r.host) : "");
    var html = printHead() + '<div class="verdict ' + esc(v) + '"><div>' +
      "<h2>" + esc(title) + "</h2>" +
      '<p class="host">' + esc(r.host) + (meta ? "  ·  " + esc(meta) : "") + "</p>" +
      "<p>" + esc(r.error ? r.summary + " " + r.error : r.summary) + "</p>" +
      '<div class="actions">' + actions + "</div></div></div>";
    if (v !== "error") {
      var hide = fx.html ? { p256ca: fx.need.ca, winroot: fx.need.ca, leafkey: fx.need.key, pqkex: fx.need.pq, h3: fx.need.pq } : null;
      // The groups list is shown under Connection, so leave it out of the findings.
      var shown = (r.findings || []).filter(function (f) { return f.id !== "groups"; });
      html += diff.html + platformsHTML(r) + chainHTML(r) + findingsHTML(shown, "What we found", { hideFix: hide }) +
        '<p class="hint" style="margin:-40px 0 64px">Why this matters: <a href="/chrome-p256-ca-distrust/">the 2027 P-256 CA distrust, explained</a>.</p>' +
        connectionHTML(r) + fx.html;
      if (!chainOnly) {
        html += '<div class="block" id="beyond-result"><div class="block-head"><h3>Beyond HTTPS</h3><p>DNS, mail, signing keys, SSH, other ports and VPN</p></div>' +
          '<ol class="progress" id="dprogress">' +
          DSECTIONS.map(function (s) {
            return '<li data-step="' + s[0] + '" class="active"><span class="st" aria-hidden="true"></span><span>' + s[1] + '</span><span class="dt"></span></li>';
          }).join("") + "</ol></div>" +
          badgeHTML(r.host);
      }
    }
    out.innerHTML = html;
    if (fx.html) loadFixPanel(fx.server, r.host, fx.need);
    if (v !== "error" && !chainOnly) loadDomain(r.host);
  }

  function loadDomain(host) {
    streamApi("/api/domain?host=" + encodeURIComponent(host), function (step, status) {
      markStep("dprogress", step, status === "error" ? "couldn't check" : "", status);
    }).then(function (d) {
      lastDomain = d;
      var box = $("beyond-result");
      if (!box) return;
      var rows = (d.sections || []).map(function (s) {
        var det = s.details || {}, kv = [];
        if (s.id === "dnssec" && det.keyAlgorithms) kv.push("Zone " + det.zone + ": " + det.keyAlgorithms.join(", "));
        if (s.id === "mail" && det.servers) det.servers.forEach(function (m) {
          kv.push(m.host + (m.reached ? (m.starttls ? "  STARTTLS " + (m.tlsVersion || "") : "  no STARTTLS") : "  unreachable"));
        });
        if (s.id === "dnssec" && det.keys && det.keys.length) kv.push("Keys: " + det.keys.join(", "));
        if (s.id === "signing" && det.keys) kv.push(det.keys.join(", "));
        if (s.id === "caa" && det.name) kv.push("At " + det.name + ": issue " + ((det.issue || []).join(", ") || "none") + (det.issueWild ? "; wildcard " + det.issueWild.join(", ") : ""));
        if (s.id === "dkim" && det.keys) det.keys.forEach(function (k) { kv.push(k.selector + "._domainkey  " + (k.revoked ? "revoked" : k.keyType + (k.bits && k.keyType === "RSA" ? " " + k.bits + "-bit" : ""))); });
        if (s.id === "ssh" && det.software) kv.push(det.software + (det.kexAlgorithms ? "  ·  key exchange: " + det.kexAlgorithms.slice(0, 4).join(", ") + (det.kexAlgorithms.length > 4 ? "…" : "") : ""));
        if (s.id === "services" && det.services) det.services.forEach(function (sv) {
          if (sv.open) kv.push(sv.service + " (" + sv.port + ")  " + (sv.tlsVersion ? sv.tlsVersion + (sv.hybridPQ ? ", post-quantum" : "") + (sv.leafKey ? ", " + sv.leafKey : "") : "open, no TLS"));
        });
        if (s.id === "vpn" && det.gateways) det.gateways.forEach(function (g) {
          kv.push(g.host + "  " + (g.reached ? [g.group, g.additionalKeyExchange, g.encryption, g.prf].filter(Boolean).join(", ") || "answered" : "no IKEv2 answer"));
        });
        var body = kv.map(function (x) { return '<p class="kv">' + esc(x) + "</p>"; }).join("") + findingsHTML(s.findings);
        return '<details><summary><span class="mark ' + esc(s.status) + '" aria-hidden="true"></span><span class="t">' + esc(s.title) +
          '</span><span class="s">' + esc(s.summary) + '</span><span class="chev">details</span></summary><div class="body">' + body + "</div></details>";
      }).join("");
      box.innerHTML = '<div class="block-head"><h3>Beyond HTTPS</h3><p>Zone ' + esc(d.zone) + '</p></div><div class="ledger">' + rows + "</div>" +
        '<p class="hint">Download the CBOM after this finishes to include these results.</p>';
    }).catch(function (e) {
      var list = $("dprogress");
      if (list) list.outerHTML = '<p class="pending">' + esc(e.message) + "</p>";
    });
  }

  function runOne(host, fresh) {
    setError("");
    if (!host) { setError("Enter a domain, like example.com."); $("host").focus(); return; }
    selectTab("one");
    var btn = $("go-one");
    busy(btn, true, "Checking");
    out.innerHTML = progressHTML(host.replace(/^https?:\/\//, "").split("/")[0]);
    scrollToResult();
    streamApi("/api/check?host=" + encodeURIComponent(host) + (fresh ? "&fresh=1" : ""), function (step, detail) {
      markStep("progress", step, detail);
    }).then(function (r) {
      var prev = r.host ? load("pc-history", {})[r.host] : null;
      renderOne(r, prev);
      if (r.verdict && r.verdict !== "error") remember(r.host, snapshotOf(r));
      setParam("host", r.host);
      document.title = r.host + ": " + (headline[r.verdict] || "checked").replace(/\.$/, "") + " — PostCurve";
    }).catch(function (e) { out.innerHTML = ""; setError(e.message); })
      .then(function () { busy(btn, false, "Check"); });
  }
  $("panel-one").addEventListener("submit", function (e) { e.preventDefault(); runOne($("host").value.trim(), false); });

  /* ---------- Bulk ---------- */
  var lastBulk = [];
  function pq(b) { return b === true ? "yes" : b === false ? "no" : "unknown"; }
  var p256Label = { affected: "chains to P-256", "at-risk": "at risk", clear: "clear", unknown: "unknown" };
  var p256Sev = { affected: "fail", "at-risk": "warn", clear: "pass" };
  var winLabel = { affected: "P-256 root", "at-risk": "at risk", clear: "clear", unknown: "unknown" };
  function pqText(s) {
    if (s.hybridPQ === true && s.defaultPQ === false) return "not default";
    return pq(s.hybridPQ);
  }

  function renderBulk(rows) {
    lastBulk = rows;
    var counts = { affected: 0, pq: 0, err: 0 };
    rows.forEach(function (s) {
      if (s.verdict === "error") counts.err++;
      if (s.p256CA === "affected" || s.windowsRoot === "affected") counts.affected++;
      if (s.hybridPQ === true) counts.pq++;
    });
    var ok = rows.length - counts.err;
    var line = plural(rows.length, "domain") + " checked. " + counts.affected + " will be distrusted by Windows, Chrome or Edge, " +
      counts.pq + " of " + ok + " support post-quantum key exchange" + (counts.err ? ", " + counts.err + " couldn't be checked." : ".");
    var body = rows.map(function (s) {
      if (s.verdict === "error") {
        return '<tr><td class="mono">' + esc(s.host) + '</td><td><span class="pill">error</span></td><td colspan="5">' + esc(s.error) + "</td></tr>";
      }
      return '<tr><td class="mono"><a href="?host=' + encodeURIComponent(s.host) + '" data-act="open" data-host="' + esc(s.host) + '">' + esc(s.host) + "</a></td>" +
        '<td><span class="pill ' + esc(s.verdict) + '">' + esc(s.verdict) + "</span></td>" +
        '<td><span class="pill ' + (p256Sev[s.p256CA] || "") + '">' + esc(p256Label[s.p256CA] || s.p256CA) + "</span></td>" +
        '<td><span class="pill ' + (p256Sev[s.windowsRoot] || "") + '">' + esc(winLabel[s.windowsRoot] || s.windowsRoot || "") + "</span></td>" +
        '<td><span class="pill ' + (s.hybridPQ && s.defaultPQ !== false ? "pass" : s.hybridPQ ? "warn" : s.hybridPQ === false ? "warn" : "") + '">' + pqText(s) + "</span></td>" +
        '<td class="mono">' + esc(s.leafKey) + "</td><td>" + esc(s.issuerOrg || s.issuer) + "</td></tr>";
    }).join("");
    out.innerHTML = printHead() + '<div class="verdict ' + (counts.affected ? "fail" : "pass") + '"><div><h2>' +
      (counts.affected ? (counts.affected === 1 ? "1 domain needs action." : counts.affected + " domains need action.") : "No P-256 CA chains or roots.") + "</h2><p>" + esc(line) + "</p>" +
      '<div class="actions"><button class="linkbtn" type="button" data-act="csv">Download CSV</button>' + exportButtons("bulk") + "</div></div></div>" +
      '<div class="table-wrap"><table><thead><tr><th>Domain</th><th>Verdict</th><th>P-256 CA</th><th>Windows root</th><th>Post-quantum</th><th>Your key</th><th>Issuer</th></tr></thead><tbody>' +
      body + "</tbody></table></div>";
    rows.forEach(function (s) {
      if (s.verdict !== "error") {
        var hist = load("pc-history", {})[s.host];
        // Bulk rows carry no findings; keep any detailed history from single checks.
        remember(s.host, { at: Date.now(), verdict: s.verdict, p256CA: s.p256CA, hybridPQ: s.hybridPQ, leafKey: s.leafKey, findings: hist && hist.findings ? hist.findings : [] });
      }
    });
  }

  function runBulk(hosts) {
    setError("");
    if (!hosts.length) { setError("Add at least one domain, one per line."); return; }
    if (hosts.length > 25) { setError("Up to 25 domains at a time here. Use the command-line tool for longer lists."); return; }
    var btn = $("go-bulk");
    busy(btn, true, "Checking " + plural(hosts.length, "domain"));
    out.innerHTML = "";
    api("/api/bulk", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hosts: hosts }) })
      .then(function (j) { renderBulk(j.results || []); setParam(); scrollToResult(); })
      .catch(function (e) { setError(e.message); })
      .then(function () { busy(btn, false, "Check all"); });
  }
  function splitHosts(text) {
    return text.split(/[\s,;]+/).map(function (s) { return s.trim(); }).filter(Boolean);
  }
  $("panel-bulk").addEventListener("submit", function (e) { e.preventDefault(); runBulk(splitHosts($("bulk-hosts").value)); });

  function download(name, text, type) {
    var a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: type }));
    a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  }
  function csvText() {
    var head = ["host", "verdict", "p256_ca", "p256_cas", "windows_root", "hybrid_pq", "default_group", "leaf_key", "issuer", "issuer_org", "cdn", "tls", "error"];
    var q = function (v) { v = v == null ? "" : String(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
    return [head.join(",")].concat(lastBulk.map(function (s) {
      return [s.host, s.verdict, s.p256CA, (s.p256CAs || []).join("; "), s.windowsRoot, pq(s.hybridPQ), s.defaultGroup, s.leafKey, s.issuer, s.issuerOrg, s.cdn, s.tls, s.error].map(q).join(",");
    })).join("\n") + "\n";
  }

  /* ---------- Reports for clients ---------- */
  var SEV = { fail: "Fix now", warn: "Upgrade", info: "Note", pass: "OK", error: "Couldn't check", skipped: "Skipped" };
  function mdCell(s) { return String(s == null ? "" : s).replace(/\|/g, "\\|").replace(/\n/g, " "); }
  function reportOne() {
    var r = lastOne;
    if (!r) return "";
    var L = [];
    L.push("# PostCurve report: " + r.host, "");
    L.push("Checked " + new Date(r.checkedAt || Date.now()).toUTCString() + ". Live result: " + SITE + "/?host=" + encodeURIComponent(r.host), "");
    L.push("**Verdict: " + (headline[r.verdict] || r.verdict).replace(/\.$/, "") + ".** " + (r.summary || ""), "");
    if (r.platforms && r.platforms.length) {
      L.push("## Executive summary", "", "| Platform | Date | Rule | This site |", "|---|---|---|---|");
      r.platforms.forEach(function (p) { L.push("| " + [p.name, fmtDate(p.date), p.rule, PLATFORM_LABEL[p.status] || p.status].map(mdCell).join(" | ") + " |"); });
      L.push("", "Post-quantum key exchange: " + (r.hybridPQ ? (r.defaultPQ === false ? "available, but a browser-style handshake gets " + r.defaultGroup : "on (X25519MLKEM768)") : r.hybridPQ === false ? "off" : "unknown") +
        (r.http3 && r.http3.group ? "; HTTP/3 uses " + r.http3.group : "") + ".", "");
    }
    if (r.tlsVersion || r.cdn || r.server) L.push("Connection: " + [r.tlsVersion, r.cdn ? "served by " + r.cdn : r.server].filter(Boolean).join(", "), "");
    var path = (r.trustPaths && r.trustPaths[0]) || r.servedChain || [];
    if (path.length) {
      L.push("## Chain of trust", "", "| Position | Certificate | Key |", "|---|---|---|");
      path.forEach(function (c, i) {
        var role = i === 0 ? "Site certificate" : (c.selfSigned || i === path.length - 1 ? "Root CA" : "Intermediate CA");
        L.push("| " + role + " | " + mdCell(c.subject) + " | " + mdCell(c.keyType) + (i > 0 && c.isP256 ? " (P-256 CA key)" : "") + " |");
      });
      L.push("");
    }
    L.push("## Findings", "");
    (r.findings || []).slice().sort(function (a, b) { return sevRank[a.severity] - sevRank[b.severity]; }).forEach(function (f) {
      L.push("- **" + SEV[f.severity] + ": " + f.title.replace(/`/g, "") + ".** " + f.detail.replace(/`/g, ""));
      if (f.severity !== "pass") (f.fix || []).forEach(function (x) { L.push("  - " + x); });
    });
    L.push("");
    if (lastDomain && lastDomain.host === r.host) {
      L.push("## Beyond HTTPS (zone " + lastDomain.zone + ")", "");
      (lastDomain.sections || []).forEach(function (s) {
        L.push("- **" + s.title + ": " + (SEV[s.status] || s.status) + ".** " + s.summary);
        (s.findings || []).forEach(function (f) { if (f.severity === "fail" || f.severity === "warn") L.push("  - " + f.title); });
      });
      L.push("");
    }
    L.push("---", "Generated by PostCurve (" + SITE + "), a free and open-source certificate and post-quantum readiness checker.", "");
    return L.join("\n");
  }
  function reportBulk() {
    var c = { blocked: 0, pqDef: 0, pqAvail: 0, classical: 0, err: 0 };
    lastBulk.forEach(function (s) {
      if (s.verdict === "error") { c.err++; return; }
      if (s.p256CA === "affected" || s.windowsRoot === "affected") c.blocked++;
      if (s.hybridPQ === true && s.defaultPQ !== false) c.pqDef++;
      else if (s.hybridPQ === true) c.pqAvail++;
      else c.classical++;
    });
    var ok = lastBulk.length - c.err;
    var L = ["# PostCurve report: " + plural(lastBulk.length, "domain"), "", "Checked " + new Date().toUTCString() + ".", "",
      "## Executive summary", "",
      "- **" + c.blocked + " of " + ok + "** will be distrusted by Windows (23 February 2027) or Chrome and Edge (15 March 2027).",
      "- **" + (ok ? Math.round(100 * c.pqDef / ok) : 0) + "%** (" + c.pqDef + " of " + ok + ") use post-quantum key exchange by default; " + c.pqAvail + " accept it but don't choose it; " + c.classical + " are classical only." +
      (c.err ? " " + c.err + " couldn't be checked." : ""), "",
      "## Sites", "",
      "| Domain | Verdict | P-256 CA | Windows root | Post-quantum | Site key | Issuer |", "|---|---|---|---|---|---|---|"];
    lastBulk.forEach(function (s) {
      if (s.verdict === "error") { L.push("| " + mdCell(s.host) + " | error | | | | | " + mdCell(s.error) + " |"); return; }
      L.push("| " + [s.host, s.verdict, p256Label[s.p256CA] || s.p256CA, winLabel[s.windowsRoot] || s.windowsRoot, pqText(s), s.leafKey, s.issuerOrg || s.issuer].map(mdCell).join(" | ") + " |");
    });
    L.push("", "---", "Generated by PostCurve (" + SITE + "), a free and open-source certificate and post-quantum readiness checker.", "");
    return L.join("\n");
  }

  /* ---------- Find subdomains ---------- */
  function runFind(domain) {
    setError("");
    if (!domain) { setError("Enter a domain, like example.com."); return; }
    var btn = $("go-find");
    busy(btn, true, "Searching logs");
    out.innerHTML = "";
    api("/api/discover?domain=" + encodeURIComponent(domain))
      .then(function (d) {
        setParam("find", d.domain);
        if (!d.names || !d.names.length) {
          out.innerHTML = '<div class="verdict"><div><h2>Nothing found.</h2><p>No certificates for ' + esc(d.domain) + " appear in the public logs.</p></div></div>";
          return;
        }
        var items = d.names.map(function (n, i) {
          return '<li><label><input type="checkbox" value="' + esc(n) + '"' + (i < 25 ? " checked" : "") + ">" + esc(n) + "</label></li>";
        }).join("");
        var iss = (d.issuers || []).slice(0, 8);
        var issHTML = iss.length ? '<div class="block"><div class="block-head"><h3>Who issues your certificates</h3><p>Current certificates in the public logs</p></div>' +
          '<div class="table-wrap"><table><thead><tr><th>Issuing CA</th><th>Certificates</th><th>CA key</th></tr></thead><tbody>' +
          iss.map(function (is) {
            return "<tr><td>" + esc(is.name) + "</td><td>" + is.certificates + '</td><td><span class="pill ' + (is.isP256 ? "fail" : is.keyType ? "pass" : "") + '">' +
              esc(is.keyType || "not looked up") + (is.isP256 ? ": distrusted from 15 March 2027" : "") + "</span></td></tr>";
          }).join("") + "</tbody></table></div></div>" : "";
        out.innerHTML = '<div class="verdict"><div><h2>' + plural(d.total, "hostname") + " found.</h2>" +
          "<p>Every name under " + esc(d.domain) + " that has appeared on a publicly logged certificate" + (d.truncated ? " (first " + d.names.length + " shown)" : "") +
          ". Pick up to 25 to check now, or pipe the full list into the command-line tool.</p>" +
          '<div class="row"><button class="btn" type="button" data-act="check-selected">Check selected</button><button class="linkbtn" type="button" data-act="select-none">Clear selection</button></div></div></div>' +
          '<ul class="names">' + items + "</ul>" + issHTML;
        scrollToResult();
      })
      .catch(function (e) { setError(e.message); })
      .then(function () { busy(btn, false, "Find"); });
  }
  $("panel-find").addEventListener("submit", function (e) { e.preventDefault(); runFind($("find-domain").value.trim()); });

  /* ---------- Paste a chain ---------- */
  function runChain(pemText) {
    setError("");
    if (pemText.indexOf("BEGIN CERTIFICATE") < 0) { setError("Paste one or more certificates in PEM format (-----BEGIN CERTIFICATE-----)."); return; }
    var btn = $("go-chain");
    busy(btn, true, "Checking");
    out.innerHTML = "";
    api("/api/chain", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ pem: pemText }) })
      .then(function (r) { renderOne(r, null, { chain: true }); setParam(); scrollToResult(); })
      .catch(function (e) { setError(e.message); })
      .then(function () { busy(btn, false, "Check chain"); });
  }
  $("panel-chain").addEventListener("submit", function (e) { e.preventDefault(); runChain($("chain-pem").value); });

  /* ---------- Published keys ---------- */
  var KEY_PLACEHOLDER = { github: "octocat", gitlab: "username", email: "name@example.com" };
  $("keys-kind").addEventListener("change", function () { $("keys-who").placeholder = KEY_PLACEHOLDER[this.value]; });
  function renderKeys(rep) {
    var v = rep.verdict || "info";
    var rows = (rep.keys || []).map(function (k) {
      var sev = k.pq ? "pass" : k.isP256 ? "warn" : "";
      return "<tr><td>" + esc(k.source) + "</td><td>" + esc(k.kind) + '</td><td><span class="pill ' + sev + '">' + esc(k.algorithm) +
        (k.bits && k.algorithm.indexOf(String(k.bits)) < 0 ? " " + k.bits + "-bit" : "") + '</span></td><td class="mono">' + esc(k.id || "") + "</td></tr>";
    }).join("");
    out.innerHTML = '<div class="verdict ' + esc(v === "info" ? "" : v) + '"><div><h2>' + esc(headline[v] || "Checked.") + "</h2>" +
      '<p class="host">' + esc(rep.subject) + "</p><p>" + esc(rep.summary) + "</p></div></div>" +
      (rows ? '<div class="block"><div class="block-head"><h3>Published keys</h3><p>' + plural(rep.keys.length, "key") + '</p></div><div class="table-wrap"><table><thead><tr><th>Where</th><th>Kind</th><th>Algorithm</th><th>Name</th></tr></thead><tbody>' + rows + "</tbody></table></div></div>" : "") +
      findingsHTML(rep.findings, "What we found") +
      ((rep.notes || []).length ? '<p class="hint">' + esc(rep.notes.join(" ")) + "</p>" : "");
  }
  function runKeys(kind, who) {
    setError("");
    if (!who) { setError(kind === "email" ? "Enter an email address." : "Enter a username."); return; }
    var btn = $("go-keys");
    busy(btn, true, "Looking up keys");
    out.innerHTML = "";
    api("/api/keys?" + kind + "=" + encodeURIComponent(who))
      .then(function (rep) { renderKeys(rep); setParam(); scrollToResult(); })
      .catch(function (e) { setError(e.message); })
      .then(function () { busy(btn, false, "Check keys"); });
  }
  $("panel-keys").addEventListener("submit", function (e) { e.preventDefault(); runKeys($("keys-kind").value, $("keys-who").value.trim()); });

  /* ---------- Result actions ---------- */
  function copyText(text, btn, okLabel) {
    var orig = btn.textContent;
    (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject())
      .then(function () { btn.textContent = okLabel || "Copied"; }, function () { btn.textContent = "Copy failed; select the text instead"; })
      .then(function () { setTimeout(function () { btn.textContent = orig; }, 1800); });
  }
  function selectFix(btn, focus) {
    var tabsEl = btn.parentNode;
    tabsEl.querySelectorAll("button").forEach(function (b) {
      var on = b === btn;
      b.setAttribute("aria-selected", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
    });
    if (focus) btn.focus();
    var need = needsFor(lastOne);
    if (lastKind === "chain") need.pq = false;
    $("fix-panel").setAttribute("aria-labelledby", btn.id);
    loadFixPanel(btn.getAttribute("data-fix"), lastOne.host, need);
    $("fix-for").innerHTML = fixFor(lastOne.host, btn.getAttribute("data-fix"));
  }
  out.addEventListener("keydown", function (e) {
    var t = e.target;
    if (!t.getAttribute || !t.getAttribute("data-fix") || (e.key !== "ArrowRight" && e.key !== "ArrowLeft")) return;
    var all = Array.prototype.slice.call(t.parentNode.querySelectorAll("button"));
    var i = all.indexOf(t);
    selectFix(all[(i + (e.key === "ArrowRight" ? 1 : all.length - 1)) % all.length], true);
    e.preventDefault();
  });
  out.addEventListener("click", function (e) {
    var fixBtn = e.target.closest("[data-fix]");
    if (fixBtn) { selectFix(fixBtn); return; }
    var t = e.target.closest("[data-act]");
    if (!t) return;
    var act = t.getAttribute("data-act");
    if (act === "copy-link") {
      copyText(location.href, t);
    } else if (act === "copy-code") {
      copyText(t.parentNode.querySelector("code").textContent, t);
    } else if (act === "copy-report") {
      copyText(t.getAttribute("data-kind") === "bulk" ? reportBulk() : reportOne(), t, "Report copied");
    } else if (act === "download-report") {
      var bulk = t.getAttribute("data-kind") === "bulk";
      download(bulk ? "postcurve-report.md" : "postcurve-" + (lastOne.host || "chain") + ".md", bulk ? reportBulk() : reportOne(), "text/markdown");
    } else if (act === "print") {
      var hosts = t.getAttribute("data-kind") === "bulk"
        ? lastBulk.filter(function (s) { return s.verdict !== "error"; }).map(function (s) { return s.host; })
        : (lastKind !== "chain" && lastOne && lastOne.host ? [lastOne.host] : []);
      if (API && hosts.length) {
        // The printable report comes from the API, laid out for paper.
        window.open(API + "/api/report?" + hosts.map(function (h) { return "host=" + encodeURIComponent(h); }).join("&") + "&print=1", "_blank", "noopener");
        return;
      }
      out.querySelectorAll(".ledger details").forEach(function (d) { d.open = true; });
      window.print();
    } else if (act === "recheck") {
      runOne(t.getAttribute("data-host"), true);
    } else if (act === "open") {
      e.preventDefault();
      $("host").value = t.getAttribute("data-host");
      runOne($("host").value, false);
    } else if (act === "csv") {
      download("postcurve-results.csv", csvText(), "text/csv");
    } else if (act === "select-none") {
      out.querySelectorAll(".names input").forEach(function (c) { c.checked = false; });
    } else if (act === "check-selected") {
      var hosts = Array.prototype.map.call(out.querySelectorAll(".names input:checked"), function (c) { return c.value; });
      selectTab("bulk");
      $("bulk-hosts").value = hosts.join("\n");
      runBulk(hosts);
    }
  });

  /* ---------- Deep links ---------- */
  var params = new URLSearchParams(location.search);
  if (params.get("host")) { $("host").value = params.get("host"); runOne(params.get("host"), false); }
  else if (params.get("find")) { selectTab("find"); $("find-domain").value = params.get("find"); runFind(params.get("find")); }
})();
