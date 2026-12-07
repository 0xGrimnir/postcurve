// Shared by every page: fills links from config.js.
(function () {
  var cfg = window.CC_CONFIG || {};
  document.querySelectorAll(".repo-link").forEach(function (a) { if (cfg.repoUrl) a.href = cfg.repoUrl; });
  document.querySelectorAll(".contact-link").forEach(function (a) {
    if (cfg.contactEmail) { a.href = "mailto:" + cfg.contactEmail; if (a.dataset.show) a.textContent = cfg.contactEmail; }
  });
  document.querySelectorAll("[data-api]").forEach(function (el) {
    el.textContent = el.textContent.replace(/https:\/\/api\.postcurve\.dev/g, (cfg.apiBase || "").replace(/\/$/, ""));
  });
})();
