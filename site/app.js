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
  function scrollToResult() {
    out.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  }
  function setParam(k, v) {
    var u = new URL(location.href);
    ["host", "find"].forEach(function (p) { u.searchParams.delete(p); });
    if (v) u.searchParams.set(k, v);
    history.replaceState(null, "", u);
  }

  /* ---------- Tabs ---------- */
  var tabs = ["one", "bulk", "find"];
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
        var n = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
        selectTab(n, true);
        e.preventDefault();
      }
    });
  });

  /* ---------- One domain ---------- */
  var headline = { fail: "Action needed.", warn: "Ready, with upgrades.", pass: "Ready.", error: "Couldn't check." };
  var sevRank = { fail: 0, warn: 1, info: 2, pass: 3 };

  function chainHTML(r) {
    var path = (r.trustPaths && r.trustPaths[0]) || r.servedChain || [];
    if (!path.length) return "";
    var served = {};
    (r.servedChain || []).forEach(function (c) { served[c.sha256] = true; });
    var items = path.map(function (c, i) {
      var caBad = i > 0 && c.isP256, mine = i === 0 && c.isP256;
      var role = i === 0 ? "Your certificate" : (c.selfSigned || i === path.length - 1 ? "Root CA" : "Intermediate CA");
      if (i > 0 && !served[c.sha256]) role += ", from the browser's root store";
      var flag = caBad ? '<p class="flag">P-256 CA key. Chrome stops trusting this on 15 March 2027.</p>'
        : mine ? '<p class="flag">P-256 key on your own certificate. Allowed, but worth replacing.</p>' : "";
      return '<li class="link' + (caBad ? " bad" : "") + (mine ? " mine-p256" : "") + '"><span class="node" aria-hidden="true"></span>' +
        '<p class="role">' + esc(role) + "</p><p class=\"name\">" + esc(c.subject) + "</p>" +
        '<span class="key">' + esc(c.keyType) + "</span>" + flag + "</li>";
    }).join("");
    return '<div class="block"><div class="block-head"><h3>Chain of trust</h3><p>From your site to the root browsers trust</p></div><ol class="chain">' + items + "</ol></div>";
  }

  function findingsHTML(list, title, note) {
    if (!list || !list.length) return "";
    var sorted = list.slice().sort(function (a, b) { return sevRank[a.severity] - sevRank[b.severity]; });
    var rows = sorted.map(findingHTML).join("");
    if (!title) return rows;
    return '<div class="block"><div class="block-head"><h3>' + esc(title) + "</h3>" + (note ? "<p>" + esc(note) + "</p>" : "") + "</div>" + rows + "</div>";
  }
  function findingHTML(f) {
    var fix = f.fix && f.fix.length && f.severity !== "pass"
      ? "<ul>" + f.fix.map(function (x) { return "<li>" + rich(x) + "</li>"; }).join("") + "</ul>" : "";
    return '<div class="finding"><span class="mark ' + esc(f.severity) + '" aria-hidden="true"></span><h4>' + rich(f.title) + "</h4><p>" + rich(f.detail) + "</p>" + fix + "</div>";
  }

  function badgeHTML(host) {
    var img = API + "/api/badge?host=" + encodeURIComponent(host);
    var link = SITE + "/?host=" + encodeURIComponent(host);
    var md = "[![PostCurve](" + img + ")](" + link + ")";
    return '<div class="block"><div class="block-head"><h3>Show it off</h3><p>A live badge for your README or site</p></div>' +
      '<div class="badge-row" style="padding-top:20px"><img src="' + esc(img) + '" alt="PostCurve status for ' + esc(host) + '" height="20">' +
      '<pre><code id="badge-md">' + esc(md) + '</code></pre></div><div class="row"><button class="btn ghost small" type="button" data-act="copy-badge">Copy Markdown</button></div></div>';
  }

  function renderOne(r) {
    var v = r.verdict || "error";
    var meta = [r.tlsVersion, r.cdn ? "served by " + r.cdn : (r.server ? r.server : "")].filter(Boolean).join("  ·  ");
    var html = '<div class="verdict ' + esc(v) + '"><div>' +
      "<h2>" + esc(headline[v] || headline.error) + "</h2>" +
      '<p class="host">' + esc(r.host) + (meta ? "  ·  " + esc(meta) : "") + "</p>" +
      "<p>" + esc(r.error ? r.summary + " " + r.error : r.summary) + "</p>" +
      '<div class="actions"><button class="linkbtn" type="button" data-act="copy-link">Copy link to this result</button>' +
      '<button class="linkbtn" type="button" data-act="recheck" data-host="' + esc(r.host) + '">Check again</button></div></div></div>';
    if (v !== "error") {
      html += chainHTML(r) + findingsHTML(r.findings, "What we found") +
        '<p class="hint" style="margin:-40px 0 64px">Why this matters: <a href="/chrome-p256-ca-distrust/">Chrome\'s P-256 CA distrust, explained</a>.</p>' +
        '<div class="block" id="beyond-result"><div class="block-head"><h3>Beyond HTTPS</h3><p>DNSSEC, mail servers and login signing keys</p></div>' +
        '<div class="pending"><span class="spinner" aria-hidden="true"></span>Checking the rest of ' + esc(r.host) + "</div></div>" +
        badgeHTML(r.host);
    }
    out.innerHTML = html;
    if (v !== "error") loadDomain(r.host);
  }

  function loadDomain(host) {
    api("/api/domain?host=" + encodeURIComponent(host)).then(function (d) {
      var box = $("beyond-result");
      if (!box) return;
      var rows = (d.sections || []).map(function (s) {
        var det = s.details || {}, kv = [];
        if (s.id === "dnssec" && det.keyAlgorithms) kv.push("Zone " + det.zone + ": " + det.keyAlgorithms.join(", "));
        if (s.id === "mail" && det.servers) det.servers.forEach(function (m) {
          kv.push(m.host + (m.reached ? (m.starttls ? "  STARTTLS " + (m.tlsVersion || "") : "  no STARTTLS") : "  unreachable"));
        });
        if (s.id === "signing" && det.keys) kv.push(det.keys.join(", "));
        var body = kv.map(function (x) { return '<p class="kv">' + esc(x) + "</p>"; }).join("") + findingsHTML(s.findings);
        return '<details><summary><span class="mark ' + esc(s.status) + '" aria-hidden="true"></span><span class="t">' + esc(s.title) +
          '</span><span class="s">' + esc(s.summary) + '</span><span class="chev">details</span></summary><div class="body">' + body + "</div></details>";
      }).join("");
      box.innerHTML = '<div class="block-head"><h3>Beyond HTTPS</h3><p>Zone ' + esc(d.zone) + '</p></div><div class="ledger">' + rows + "</div>";
    }).catch(function (e) {
      var box = $("beyond-result");
      if (box) box.querySelector(".pending").textContent = e.message;
    });
  }

  function runOne(host, fresh) {
    setError("");
    if (!host) { setError("Enter a domain, like example.com."); $("host").focus(); return; }
    var btn = $("go-one");
    busy(btn, true, "Checking");
    out.innerHTML = "";
    api("/api/check?host=" + encodeURIComponent(host) + (fresh ? "&fresh=1" : ""))
      .then(function (r) {
        renderOne(r); setParam("host", r.host); scrollToResult();
        document.title = r.host + ": " + (headline[r.verdict] || "checked").replace(/\.$/, "") + " — PostCurve";
      })
      .catch(function (e) { setError(e.message); })
      .then(function () { busy(btn, false, "Check"); });
  }
  $("panel-one").addEventListener("submit", function (e) { e.preventDefault(); runOne($("host").value.trim(), false); });

  /* ---------- Bulk ---------- */
  var lastBulk = [];
  function pq(b) { return b === true ? "yes" : b === false ? "no" : "unknown"; }
  var p256Label = { affected: "chains to P-256", "at-risk": "at risk", clear: "clear", unknown: "unknown" };
  var p256Sev = { affected: "fail", "at-risk": "warn", clear: "pass" };

  function renderBulk(rows) {
    lastBulk = rows;
    var counts = { affected: 0, pq: 0, err: 0 };
    rows.forEach(function (s) {
      if (s.verdict === "error") counts.err++;
      if (s.p256CA === "affected") counts.affected++;
      if (s.hybridPQ === true) counts.pq++;
    });
    var ok = rows.length - counts.err;
    var line = plural(rows.length, "domain") + " checked. " + counts.affected + " chain to a P-256 CA, " +
      counts.pq + " of " + ok + " support post-quantum key exchange" + (counts.err ? ", " + counts.err + " couldn't be checked." : ".");
    var body = rows.map(function (s) {
      if (s.verdict === "error") {
        return '<tr><td class="mono">' + esc(s.host) + '</td><td><span class="pill">error</span></td><td colspan="4">' + esc(s.error) + "</td></tr>";
      }
      return '<tr><td class="mono"><a href="?host=' + encodeURIComponent(s.host) + '" data-act="open" data-host="' + esc(s.host) + '">' + esc(s.host) + "</a></td>" +
        '<td><span class="pill ' + esc(s.verdict) + '">' + esc(s.verdict) + "</span></td>" +
        '<td><span class="pill ' + (p256Sev[s.p256CA] || "") + '">' + esc(p256Label[s.p256CA] || s.p256CA) + "</span></td>" +
        '<td><span class="pill ' + (s.hybridPQ ? "pass" : s.hybridPQ === false ? "warn" : "") + '">' + pq(s.hybridPQ) + "</span></td>" +
        '<td class="mono">' + esc(s.leafKey) + "</td><td>" + esc(s.issuerOrg || s.issuer) + "</td></tr>";
    }).join("");
    out.innerHTML = '<div class="verdict ' + (counts.affected ? "fail" : "pass") + '"><div><h2>' +
      (counts.affected ? (counts.affected === 1 ? "1 domain needs action." : counts.affected + " domains need action.") : "No P-256 CA chains.") + '</h2><p>' + esc(line) + "</p>" +
      '<div class="actions"><button class="linkbtn" type="button" data-act="csv">Download CSV</button></div></div></div>' +
      '<div class="table-wrap"><table><thead><tr><th>Domain</th><th>Verdict</th><th>P-256 CA</th><th>Post-quantum</th><th>Your key</th><th>Issuer</th></tr></thead><tbody>' +
      body + "</tbody></table></div>";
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

  function downloadCSV() {
    var head = ["host", "verdict", "p256_ca", "p256_cas", "hybrid_pq", "leaf_key", "issuer", "issuer_org", "cdn", "tls", "error"];
    var q = function (v) { v = v == null ? "" : String(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
    var lines = [head.join(",")].concat(lastBulk.map(function (s) {
      return [s.host, s.verdict, s.p256CA, (s.p256CAs || []).join("; "), pq(s.hybridPQ), s.leafKey, s.issuer, s.issuerOrg, s.cdn, s.tls, s.error].map(q).join(",");
    }));
    var a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([lines.join("\n") + "\n"], { type: "text/csv" }));
    a.download = "postcurve-results.csv";
    document.body.appendChild(a); a.click(); a.remove();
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
        out.innerHTML = '<div class="verdict"><div><h2>' + plural(d.total, "hostname") + " found.</h2>" +
          "<p>Every name under " + esc(d.domain) + " that has appeared on a publicly logged certificate" + (d.truncated ? " (first " + d.names.length + " shown)" : "") +
          ". Pick up to 25 to check now, or pipe the full list into the command-line tool.</p>" +
          '<div class="row"><button class="btn" type="button" data-act="check-selected">Check selected</button><button class="linkbtn" type="button" data-act="select-none">Clear selection</button></div></div></div>' +
          '<ul class="names">' + items + "</ul>";
        scrollToResult();
      })
      .catch(function (e) { setError(e.message); })
      .then(function () { busy(btn, false, "Find"); });
  }
  $("panel-find").addEventListener("submit", function (e) { e.preventDefault(); runFind($("find-domain").value.trim()); });

  /* ---------- Result actions ---------- */
  out.addEventListener("click", function (e) {
    var t = e.target.closest("[data-act]");
    if (!t) return;
    var act = t.getAttribute("data-act");
    if (act === "copy-link" || act === "copy-badge") {
      var text = act === "copy-link" ? location.href : $("badge-md").textContent;
      (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject())
        .then(function () { t.textContent = "Copied"; }, function () { t.textContent = "Select and copy the text above"; });
    } else if (act === "recheck") {
      runOne(t.getAttribute("data-host"), true);
    } else if (act === "open") {
      e.preventDefault();
      selectTab("one");
      $("host").value = t.getAttribute("data-host");
      runOne($("host").value, false);
    } else if (act === "csv") {
      downloadCSV();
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
