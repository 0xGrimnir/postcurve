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
        selectTab(tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length], true);
        e.preventDefault();
      }
    });
  });

  /* ---------- Glossary hints ---------- */
  var TERMS = [
    ["ECDSA P-256", "p-256", "The elliptic curve Chrome stops trusting in CA keys from 15 March 2027."],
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
    ["P-256", "p-256", "The elliptic curve Chrome stops trusting in CA keys from 15 March 2027."]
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
  var lastOne = null, lastDomain = null;

  var STEPS = [
    ["resolve", "Finding the server"],
    ["handshake", "TLS handshake"],
    ["chain", "Reading the certificate chain"],
    ["pq", "Testing post-quantum key exchange"]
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
      var caBad = i > 0 && c.isP256, mine = i === 0 && c.isP256;
      var role = i === 0 ? "Your certificate" : (c.selfSigned || i === path.length - 1 ? "Root CA" : "Intermediate CA");
      if (i > 0 && !served[c.sha256]) role += ", from the browser's root store";
      var flag = caBad ? '<p class="flag">' + glossify("P-256 CA key. Chrome stops trusting this on 15 March 2027.", used) + "</p>"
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
    pqkex: "Post-quantum key exchange is on", trust: "The certificate is trusted again", expiry: "The certificate was renewed"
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

  /* ---------- Fix it: per-server steps ---------- */
  var SERVERS = [["nginx", "nginx"], ["apache", "Apache"], ["caddy", "Caddy"], ["haproxy", "HAProxy"], ["iis", "IIS / Windows"], ["cloudflare", "Cloudflare"], ["acme", "certbot / acme.sh"]];
  function fixSteps(id, host, need) {
    var H = host, s = [];
    var newCert = "Get the replacement certificate first (the certbot / acme.sh tab shows how), or ask your CA for one issued from a P-384 or RSA-3072+ CA key.";
    switch (id) {
      case "nginx":
        if (need.ca || need.key) s.push(["Install the new certificate with its full chain", newCert,
          "ssl_certificate     /etc/letsencrypt/live/" + H + "/fullchain.pem;\nssl_certificate_key /etc/letsencrypt/live/" + H + "/privkey.pem;"]);
        if (need.pq) s.push(["Accept post-quantum key exchange", "Needs nginx built against OpenSSL 3.5 or later. Run nginx -V to check.",
          "# in the http or server block\nssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;"]);
        s.push(["Apply", "Test the configuration, then reload without dropping connections.", "sudo nginx -t && sudo systemctl reload nginx"]);
        break;
      case "apache":
        if (need.ca || need.key) s.push(["Install the new certificate with its full chain", newCert,
          "SSLCertificateFile    /etc/letsencrypt/live/" + H + "/fullchain.pem\nSSLCertificateKeyFile /etc/letsencrypt/live/" + H + "/privkey.pem"]);
        if (need.pq) s.push(["Accept post-quantum key exchange", "Needs Apache httpd linked against OpenSSL 3.5 or later.",
          "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1"]);
        s.push(["Apply", "On Red Hat-style systems the service is httpd rather than apache2.", "sudo apachectl configtest && sudo systemctl reload apache2"]);
        break;
      case "caddy":
        if (need.key || need.ca) s.push(["Ask for a P-384 key", "Add this to the global options block at the top of your Caddyfile. Caddy uses it the next time it issues the certificate.",
          "{\n\tkey_type p384\n}"]);
        if (need.pq) s.push(["Accept post-quantum key exchange", "Recent Caddy releases offer X25519MLKEM768 by default. Upgrade Caddy and remove any custom curves list from your tls directive.", "caddy upgrade"]);
        s.push(["Apply", "Reload Caddy to pick up the change.", "caddy reload --config /etc/caddy/Caddyfile"]);
        break;
      case "haproxy":
        if (need.ca || need.key) s.push(["Install the new certificate with its full chain", "HAProxy reads one PEM file holding the full chain and the private key. " + newCert,
          "frontend https\n    bind :443 ssl crt /etc/haproxy/certs/" + H + ".pem"]);
        if (need.pq) s.push(["Accept post-quantum key exchange", "Needs HAProxy built against OpenSSL 3.5 or later.",
          "global\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-384"]);
        s.push(["Apply", "Check the configuration, then reload.", "sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy"]);
        break;
      case "iis":
        if (need.ca || need.key) s.push(["Request a P-384 certificate", "Save this as request.inf, create the request with certreq, send request.csr to your CA, then import the issued certificate under Server Certificates in IIS Manager and select it in the site's https binding.",
          '[NewRequest]\nSubject = "CN=' + H + '"\nKeyAlgorithm = ECDSA_P384\nKeyLength = 384\nHashAlgorithm = SHA384\nProviderName = "Microsoft Software Key Storage Provider"\nMachineKeySet = TRUE\nRequestType = PKCS10\n[Extensions]\n2.5.29.17 = "{text}"\n_continue_ = "dns=' + H + '"\n\n# then, in PowerShell:\ncertreq -new request.inf request.csr']);
        if (need.pq) s.push(["Post-quantum key exchange", "Support depends on your Windows Server version. Check Microsoft's current documentation, or put a proxy or CDN that supports X25519MLKEM768 in front of IIS.", ""]);
        break;
      case "cloudflare":
        if (need.ca || need.key) s.push(["Change the edge certificate", "In the Cloudflare dashboard open SSL/TLS, then Edge Certificates. Check which certificate authority issues your edge certificate and choose one without a P-256 CA key, or follow Cloudflare's guidance for 15 March. Cloudflare manages the edge key itself.", ""]);
        if (need.pq) s.push(["Post-quantum key exchange", "Cloudflare offers X25519MLKEM768 to browsers at its edge. If this check says it's off, make sure the hostname is proxied (orange cloud) and no custom TLS settings restrict it.", ""]);
        break;
      case "acme":
        s.push(["Reissue with a P-384 key (certbot)", "Let's Encrypt's current ECDSA chain uses P-384 keys, so this fixes both your key and the chain. Reload your web server afterwards.",
          "sudo certbot renew --cert-name " + H + " --key-type ecdsa --elliptic-curve secp384r1 --force-renewal"]);
        s.push(["Or RSA-3072 (certbot)", "If some of your clients can't use ECDSA.", "sudo certbot renew --cert-name " + H + " --key-type rsa --rsa-key-size 3072 --force-renewal"]);
        s.push(["acme.sh", "Then reinstall the certificate with your usual --install-cert command.", "acme.sh --issue -d " + H + " --keylength ec-384 --force"]);
        break;
    }
    return s;
  }
  function defaultServer(r, need) {
    var sv = (r.server || "").toLowerCase();
    if (r.cdn === "Cloudflare") return "cloudflare";
    if (sv.indexOf("nginx") >= 0) return "nginx";
    if (sv.indexOf("apache") >= 0) return "apache";
    if (sv.indexOf("caddy") >= 0) return "caddy";
    if (sv.indexOf("microsoft-iis") >= 0) return "iis";
    return need.pq ? "nginx" : "acme";
  }
  function codeBox(code) {
    return '<div class="codebox"><pre><code>' + esc(code) + '</code></pre><button class="copy" type="button" data-act="copy-code">Copy</button></div>';
  }
  function fixPanel(id, host, need) {
    return fixSteps(id, host, need).map(function (st) {
      return "<h4>" + esc(st[0]) + "</h4><p>" + glossify(esc(st[1])) + "</p>" + (st[2] ? codeBox(st[2]) : "");
    }).join("");
  }
  function fixFor(host, id) {
    var name = "";
    SERVERS.forEach(function (s) { if (s[0] === id) name = s[1]; });
    return "Steps for " + esc(host) + " on " + esc(name);
  }
  function fixesHTML(r) {
    var f = {};
    (r.findings || []).forEach(function (x) { f[x.id] = x.severity; });
    var bad = function (s) { return s === "fail" || s === "warn"; };
    var need = { ca: bad(f.p256ca), key: bad(f.leafkey), pq: bad(f.pqkex) };
    if (!need.ca && !need.key && !need.pq) return { html: "", need: need };
    var def = defaultServer(r, need);
    var detected = r.cdn || (r.server ? r.server.split("/")[0] : "");
    var tabsHtml = SERVERS.map(function (s) {
      var on = s[0] === def;
      return '<button role="tab" type="button" id="fixtab-' + s[0] + '" aria-selected="' + on + '" tabindex="' + (on ? 0 : -1) + '" data-fix="' + s[0] + '">' + esc(s[1]) +
        (on && detected && s[0] !== "acme" ? ' <span class="det">(detected)</span>' : "") + "</button>";
    }).join("");
    var html = '<div class="block fixes" id="fixes"><div class="block-head"><h3>Fix it</h3><p id="fix-for">' + fixFor(r.host, def) + "</p></div>" +
      '<div class="tabs" role="tablist" aria-label="Server type">' + tabsHtml + "</div>" +
      '<div class="fix-panel" role="tabpanel" id="fix-panel" aria-labelledby="fixtab-' + def + '">' + fixPanel(def, r.host, need) + "</div>" +
      '<p class="hint">Then press <b>Check again</b> at the top to confirm the fix.</p></div>';
    return { html: html, need: need };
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
  function printHead() {
    return '<p class="print-head">PostCurve report, generated ' + esc(new Date().toLocaleString()) + ". " + esc(SITE.replace(/^https?:\/\//, "")) + "</p>";
  }

  function renderOne(r, prev) {
    lastOne = r; lastDomain = null;
    var v = r.verdict || "error";
    var diff = v === "error" ? { html: "", fixedAll: false } : diffHTML(prev, r);
    var title = diff.fixedAll && v === "pass" ? "Fixed." : (headline[v] || headline.error);
    var meta = [r.tlsVersion, r.cdn ? "served by " + r.cdn : (r.server ? r.server : "")].filter(Boolean).join("  ·  ");
    var fx = v === "error" ? { html: "", need: {} } : fixesHTML(r);
    var html = printHead() + '<div class="verdict ' + esc(v) + '"><div>' +
      "<h2>" + esc(title) + "</h2>" +
      '<p class="host">' + esc(r.host) + (meta ? "  ·  " + esc(meta) : "") + "</p>" +
      "<p>" + esc(r.error ? r.summary + " " + r.error : r.summary) + "</p>" +
      '<div class="actions"><button class="linkbtn" type="button" data-act="recheck" data-host="' + esc(r.host) + '">Check again</button>' +
      '<button class="linkbtn" type="button" data-act="copy-link">Copy link</button>' + (v !== "error" ? exportButtons("one") : "") + "</div></div></div>";
    if (v !== "error") {
      var hide = fx.html ? { p256ca: fx.need.ca, leafkey: fx.need.key, pqkex: fx.need.pq } : null;
      html += diff.html + chainHTML(r) + findingsHTML(r.findings, "What we found", { hideFix: hide }) +
        '<p class="hint" style="margin:-40px 0 64px">Why this matters: <a href="/chrome-p256-ca-distrust/">Chrome\'s P-256 CA distrust, explained</a>.</p>' +
        fx.html +
        '<div class="block" id="beyond-result"><div class="block-head"><h3>Beyond HTTPS</h3><p>DNSSEC, mail servers and login signing keys</p></div>' +
        '<ol class="progress" id="dprogress">' +
        [["dnssec", "DNSSEC"], ["mail", "Mail servers"], ["signing", "Login signing keys"]].map(function (s) {
          return '<li data-step="' + s[0] + '" class="active"><span class="st" aria-hidden="true"></span><span>' + s[1] + '</span><span class="dt"></span></li>';
        }).join("") + "</ol></div>" +
        badgeHTML(r.host);
    }
    out.innerHTML = html;
    if (v !== "error") loadDomain(r.host);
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
        if (s.id === "signing" && det.keys) kv.push(det.keys.join(", "));
        var body = kv.map(function (x) { return '<p class="kv">' + esc(x) + "</p>"; }).join("") + findingsHTML(s.findings);
        return '<details><summary><span class="mark ' + esc(s.status) + '" aria-hidden="true"></span><span class="t">' + esc(s.title) +
          '</span><span class="s">' + esc(s.summary) + '</span><span class="chev">details</span></summary><div class="body">' + body + "</div></details>";
      }).join("");
      box.innerHTML = '<div class="block-head"><h3>Beyond HTTPS</h3><p>Zone ' + esc(d.zone) + '</p></div><div class="ledger">' + rows + "</div>";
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
    out.innerHTML = printHead() + '<div class="verdict ' + (counts.affected ? "fail" : "pass") + '"><div><h2>' +
      (counts.affected ? (counts.affected === 1 ? "1 domain needs action." : counts.affected + " domains need action.") : "No P-256 CA chains.") + "</h2><p>" + esc(line) + "</p>" +
      '<div class="actions"><button class="linkbtn" type="button" data-act="csv">Download CSV</button>' + exportButtons("bulk") + "</div></div></div>" +
      '<div class="table-wrap"><table><thead><tr><th>Domain</th><th>Verdict</th><th>P-256 CA</th><th>Post-quantum</th><th>Your key</th><th>Issuer</th></tr></thead><tbody>' +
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
    var head = ["host", "verdict", "p256_ca", "p256_cas", "hybrid_pq", "leaf_key", "issuer", "issuer_org", "cdn", "tls", "error"];
    var q = function (v) { v = v == null ? "" : String(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
    return [head.join(",")].concat(lastBulk.map(function (s) {
      return [s.host, s.verdict, s.p256CA, (s.p256CAs || []).join("; "), pq(s.hybridPQ), s.leafKey, s.issuer, s.issuerOrg, s.cdn, s.tls, s.error].map(q).join(",");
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
    var L = ["# PostCurve report: " + plural(lastBulk.length, "domain"), "", "Checked " + new Date().toUTCString() + ".", "",
      "| Domain | Verdict | P-256 CA | Post-quantum | Site key | Issuer |", "|---|---|---|---|---|---|"];
    lastBulk.forEach(function (s) {
      if (s.verdict === "error") { L.push("| " + mdCell(s.host) + " | error | | | | " + mdCell(s.error) + " |"); return; }
      L.push("| " + [s.host, s.verdict, p256Label[s.p256CA] || s.p256CA, pq(s.hybridPQ), s.leafKey, s.issuerOrg || s.issuer].map(mdCell).join(" | ") + " |");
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
    var panel = $("fix-panel");
    var f = {};
    (lastOne.findings || []).forEach(function (x) { f[x.id] = x.severity; });
    var bad = function (s) { return s === "fail" || s === "warn"; };
    panel.innerHTML = fixPanel(btn.getAttribute("data-fix"), lastOne.host, { ca: bad(f.p256ca), key: bad(f.leafkey), pq: bad(f.pqkex) });
    panel.setAttribute("aria-labelledby", btn.id);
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
      download(bulk ? "postcurve-report.md" : "postcurve-" + lastOne.host + ".md", bulk ? reportBulk() : reportOne(), "text/markdown");
    } else if (act === "print") {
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
