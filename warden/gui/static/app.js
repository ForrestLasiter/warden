"use strict";

/* The session token arrives in a <meta> tag (not an inline script) so the page
   can run under a strict Content-Security-Policy with no inline code. */
const TOKEN = (document.querySelector('meta[name="warden-token"]') || {}).content || "";
const SEV = ["Clean", "Info", "Low", "Medium", "High", "Critical"];
const SEV_CLASS = ["clean", "info", "low", "medium", "high", "critical"];
const TITLES = {
  overview: "Overview", scan: "Scan", sweep: "System sweep", history: "History", quarantine: "Quarantine",
  protection: "Protection", schedules: "Schedules", rules: "Detection rules", settings: "Settings", about: "About",
};

const ICON = {
  engines: '<svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>',
  scan: '<svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>',
  threat: '<svg viewBox="0 0 24 24"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
  quarantine: '<svg viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  history: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 16 14"/></svg>',
  empty: '<svg viewBox="0 0 24 24"><path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/></svg>',
  ok: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M8 12.5l2.5 2.5L16 9.5"/></svg>',
  attention: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><line x1="12" y1="7.5" x2="12" y2="12.5"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>',
  info: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><line x1="12" y1="11" x2="12" y2="16"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>',
  shield: '<svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>',
  shieldAlert: '<svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="15.5" x2="12.01" y2="15.5"/></svg>',
  folder: '<svg viewBox="0 0 24 24"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>',
  file: '<svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>',
  drive: '<svg viewBox="0 0 24 24"><rect x="2" y="13" width="20" height="8" rx="2"/><path d="M5.5 13 8 4h8l2.5 9"/><line x1="6" y1="17" x2="6.01" y2="17"/></svg>',
  calendar: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/></svg>',
};

/* ---------- helpers ---------- */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const el = (tag, attrs = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k === "html") n.innerHTML = v;      // only ever a constant from ICON
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) n.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids) if (kid != null) n.append(kid);
  return n;
};
const icon = (name, cls) => el("span", { class: "ico " + (cls || ""), html: ICON[name], "aria-hidden": "true" });

class ApiError extends Error {
  constructor(message, status, data) { super(message); this.status = status; this.data = data || {}; }
}
async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { "X-Warden-Token": TOKEN, "Content-Type": "application/json", ...(opts.headers || {}) } });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(data.error || `HTTP ${res.status}`, res.status, data);
  return data;
}
const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body || {}) });

let toastTimer = null;
function toast(msg, kind = "") {
  const t = $("#toast");
  t.textContent = msg; t.className = "toast" + (kind ? " " + kind : ""); t.hidden = false;
  // Errors stay up longer - and are ALSO shown inline next to the form, where
  // they persist, so nothing important lives only in a message that vanishes.
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, kind === "error" ? 12000 : 6000);
}
/* A persistent error tied to a form (SC 3.3.1 / 4.1.3). Pass null to clear. */
function formError(box, message, input) {
  box.textContent = "";
  box.hidden = !message;
  if (input) {
    if (message) { input.setAttribute("aria-invalid", "true"); input.setAttribute("aria-errormessage", box.id); }
    else { input.removeAttribute("aria-invalid"); input.removeAttribute("aria-errormessage"); }
  }
  if (message) box.append(el("strong", { text: "Problem: " }), message);
}
/* Screen-reader progress, at most one announcement every few seconds. */
let srLast = 0;
function srAnnounce(message, force) {
  const now = Date.now();
  if (!force && now - srLast < 6000) return;
  srLast = now;
  $("#srStatus").textContent = message;
}
/* A table that may be wider than a narrow screen scrolls inside its own
   focusable region, so keyboard users can reach the hidden columns. */
function tableRegion(table, label) {
  return el("div", { class: "table-wrap", role: "region", "aria-label": label, tabindex: "0" }, table);
}
function makeTable(caption, headers) {
  const table = el("table", {}, el("caption", { text: caption }),
    el("thead", {}, el("tr", {}, ...headers.map((h) => el("th", { scope: "col", text: h })))));
  const tbody = el("tbody");
  table.append(tbody);
  return { table, tbody };
}
const badge = (i) => el("span", { class: "badge badge-" + SEV_CLASS[i] }, SEV[i]);
/* Outcome of a whole scan, for lists of past scans. A scan with no threats is
   only "Clean" if it also covered everything; a severity word is not used here
   because a past report's summary records how many threats, not how severe. */
const outcomeBadge = (e) => e.threats ? pill("high", e.threats === 1 ? "1 threat" : `${e.threats} threats`)
  : e.complete === false ? pill("medium", "Incomplete") : pill("clean", "Clean");
const pill = (cls, text) => el("span", { class: "badge badge-" + cls }, text);
const fmtTime = (s) => (s || "").replace("T", " ").slice(0, 16);
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
function relTime(iso) {
  const t = Date.parse(iso);
  if (!t) return "";
  const mins = Math.round((Date.now() - t) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return plural(mins, "minute") + " ago";
  const hours = Math.round(mins / 60);
  if (hours < 24) return plural(hours, "hour") + " ago";
  const days = Math.round(hours / 24);
  if (days < 60) return plural(days, "day") + " ago";
  return fmtTime(iso).slice(0, 10);
}
function emptyNote(iconName, text) { return el("p", { class: "empty", html: ICON[iconName] || ICON.empty }, text); }
function loadError(box, what, err) {
  box.textContent = "";
  box.append(el("p", { class: "empty", role: "alert", text: `Could not load ${what}: ${err.message}` }));
}

/* ---------- theme ---------- */
function applyTheme(choice) {
  document.documentElement.setAttribute("data-theme", choice);
  $$(".theme-btn").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.themeChoice === choice)));
  try { localStorage.setItem("warden-theme", choice); } catch (_) {}
}
$$(".theme-btn").forEach((b) => b.addEventListener("click", () => applyTheme(b.dataset.themeChoice)));
(function () { let s = "system"; try { s = localStorage.getItem("warden-theme") || "system"; } catch (_) {} applyTheme(s); })();

/* ---------- navigation ---------- */
const navItems = $$(".nav-item");
/* Only real page names, never inherited object properties ("#constructor"). */
const isView = (key) => typeof key === "string" && Object.prototype.hasOwnProperty.call(TITLES, key);
/* A Map, not an object: page names come from the address bar, and a Map has no
   inherited keys ("constructor", "__proto__") to dispatch to. */
const LOADERS = new Map();
let currentView = "overview";
function showView(key, opts = {}) {
  if (!isView(key)) key = "overview";
  currentView = key;
  navItems.forEach((b) => {
    const on = b.dataset.view === key;
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
  $$(".view").forEach((v) => { v.hidden = v.id !== "panel-" + key; });
  $("#pageTitle").textContent = TITLES[key];
  document.title = `${TITLES[key]} — Warden`;
  const loader = LOADERS.get(key);
  if (typeof loader === "function") loader();
  // From the sidebar, focus stays on the sidebar button; a jump from inside a
  // page moves focus to the new page's heading (or the scan box).
  if (opts.focus === "input" && key === "scan") $("#scanPath").focus();
  else if (opts.focus === "input" || opts.focus === "heading") $("#pageTitle").focus({ preventScroll: true });
  window.scrollTo(0, 0);
  try { history.replaceState(null, "", "#" + key); } catch (_) {}
}
navItems.forEach((b) => b.addEventListener("click", () => showView(b.dataset.view)));
window.addEventListener("hashchange", () => {
  const key = location.hash.slice(1);
  if (isView(key) && key !== currentView) showView(key, { focus: "heading" });
});
document.addEventListener("click", (e) => {
  const t = e.target.closest("[data-goto]");
  if (t) showView(t.dataset.goto, { focus: "input" });
});
// Back-compat with the old tab API used by tests and tools.
function selectTab(tab, focusInput) { showView(tab.dataset.view, { focus: focusInput ? "input" : undefined }); }

/* ---------- status (top bar + notices) ---------- */
let statusCache = null;
async function loadStatus() {
  try {
    statusCache = await api("/api/status");
    const active = statusCache.active.length ? statusCache.active.join(", ") : "none";
    const line = $("#engineStatus");
    line.textContent = "";
    line.append(el("span", { class: "dot" + (statusCache.warnings && statusCache.warnings.length ? " dot-warn" : ""), "aria-hidden": "true" }),
      `Engines: ${active}`);
    if (statusCache.version) $("#footerVersion").textContent = `Warden v${statusCache.version}`;
    if (statusCache.address) $("#localAddress").textContent = statusCache.address;
    renderNotices(statusCache);
    // Offline mode is a hard switch on the server: reflect it instead of
    // offering a checkbox that can't do anything.
    $$("#scanOnline, #sweepOnline").forEach((box) => {
      box.disabled = Boolean(statusCache.offline);
      if (statusCache.offline) box.checked = false;
    });
    $$(".offline-note").forEach((n) => { n.hidden = !statusCache.offline; });
  } catch (e) { $("#engineStatus").textContent = "Could not load engine status"; }
  return statusCache;
}

function renderNotices(status) {
  const box = $("#notices");
  box.textContent = "";
  (status.warnings || []).forEach((w) => box.append(
    el("p", { class: "notice notice-warn" }, el("strong", { text: "Reduced coverage: " }), w)));
  (status.advisories || []).forEach((a) => box.append(
    el("p", { class: "notice" }, el("strong", { text: "Note: " }), a)));
  box.hidden = !box.childElementCount;
}

/* ---------- overview ---------- */
function statCard(iconName, num, sub, label, tone, goto) {
  const number = el("div", { class: "stat-num" }, String(num));
  if (sub) number.append(" ", el("small", { text: sub }));
  const body = [el("div", { class: "stat-ico " + (tone || ""), html: ICON[iconName], "aria-hidden": "true" }),
    el("div", {}, number, el("div", { class: "stat-label", text: label }))];
  return goto ? el("button", { type: "button", class: "stat stat-link", "data-goto": goto }, ...body)
    : el("div", { class: "stat" }, ...body);
}

/* Where each posture check can be acted on in the app (its advice text is
   written for the command line). */
const CHECK_ACTIONS = {
  engines: ["rules", "Detection rules"], signatures: ["rules", "Detection rules"],
  rules: ["rules", "Detection rules"], post_quantum: ["rules", "Detection rules"],
  schedule: ["schedules", "Set up a schedule"], last_scan: ["sweep", "Run a sweep"],
  quarantine: ["settings", "Open settings"], network: ["settings", "Open settings"],
  audit: ["settings", "Open settings"], retention: ["settings", "Open settings"],
};
function actionFor(c) {
  if (c.id === "last_scan" && /threat/.test(c.detail) && !/\b0 threat/.test(c.detail)) return ["history", "Review in History"];
  return CHECK_ACTIONS[c.id] || null;
}
function checkAction(c) {
  const a = actionFor(c);
  if (!a || c.status !== "attention") return null;
  return el("button", { type: "button", class: "btn btn-small", "data-goto": a[0], "aria-label": `${a[1]}: ${c.title}` }, a[1]);
}

let protectionCache = null;
async function loadProtection(force) {
  if (force) protectionCache = await post("/api/protection/refresh", {});
  else if (!protectionCache) protectionCache = await api("/api/protection");
  return protectionCache;
}

function renderHero(state, title, detail) {
  const hero = $("#hero");
  hero.className = "hero hero-" + state;
  const iconBox = $("#heroIcon");
  iconBox.textContent = "";
  iconBox.append(icon(state === "ok" ? "shield" : "shieldAlert"));
  $("#heroTitle").textContent = title;
  $("#heroDetail").textContent = detail;
}

async function loadOverview() {
  const box = $("#overviewStats");
  const recent = $("#overviewRecent");
  const advice = $("#overviewAdvice");
  try {
    const [status, hist, quar] = await Promise.all([
      statusCache ? Promise.resolve(statusCache) : loadStatus(),
      api("/api/history"), api("/api/quarantine"),
    ]);
    const entries = hist.entries || [];
    const last = entries[0];
    const quarActive = (quar.entries || []).filter((e) => !e.restored).length;
    updateQuarantineCount(quarActive);
    const activeCount = status ? status.active.length : 0;
    const engineTotal = status ? Object.keys(status.engines || {}).length : 0;

    box.textContent = "";
    box.append(
      statCard("engines", activeCount, engineTotal ? `/ ${engineTotal}` : "", "Detection engines active", "", "rules"),
      statCard("scan", entries.length, "", "Scans in history", "", "history"),
      statCard("threat", last ? last.threats : 0, "", "Threats in the latest scan", last && last.threats ? "danger" : "success", "history"),
      statCard("quarantine", quarActive, "", "Files in quarantine", quarActive ? "warn" : "", "quarantine"),
    );

    recent.textContent = "";
    if (!entries.length) {
      recent.append(emptyNote("empty", "No scans yet. Run one to see it here."));
    } else {
      entries.slice(0, 6).forEach((e) => {
        recent.append(el("div", { class: "recent-item" },
          outcomeBadge(e),
          el("div", { class: "ri-main" },
            el("div", { text: `${e.kind === "sweep" ? "System sweep" : "Scan"} — ${plural(e.files_scanned, "file")}` }),
            el("div", { class: "ri-target", text: e.root })),
          el("span", { class: "recent-time", text: relTime(e.when) || fmtTime(e.when) })));
      });
    }

    // Hero: threats beat everything; then attention items; then all clear.
    // It is drawn from the scan history at once, then refined when the
    // protection checks (slower: they ask the OS about scheduled tasks) arrive.
    drawHero(last, null);
    advice.textContent = "";
    advice.append(el("p", { class: "empty muted", text: "Checking…" }));
    let prot = null;
    try { prot = await loadProtection(); } catch (_) { prot = null; }
    const attention = prot ? prot.posture.checks.filter((c) => c.status === "attention") : [];
    updateProtectionCount(attention.length);
    if (currentView !== "overview") return;
    drawHero(last, prot ? attention : null);

    advice.textContent = "";
    if (!prot) {
      advice.append(emptyNote("info", "Protection checks could not be loaded."));
    } else if (!attention.length) {
      advice.append(emptyNote("ok", "Nothing to do — every check passed."));
    } else {
      attention.slice(0, 4).forEach((c) => advice.append(el("div", { class: "advice-item" },
        icon("attention", "tone-warn"),
        el("div", { class: "ai-main" }, el("strong", { text: c.title }), el("div", { class: "muted", text: c.detail })),
        checkAction(c))));
    }
  } catch (e) {
    box.textContent = ""; box.append(el("p", { class: "empty", text: "Could not load overview." }));
  }
}

/* attention: the protection items needing attention, or null while unknown. */
function drawHero(last, attention) {
    if (last && last.threats) {
      renderHero("danger", `${plural(last.threats, "threat")} found in your latest scan`,
        `${last.kind === "sweep" ? "System sweep" : "Scan"} of ${last.root}, ${relTime(last.when)}. Review the results and quarantine anything you don't recognise.`);
    } else if (!last) {
      renderHero("warn", "Run your first scan", "Warden hasn't scanned this computer yet. A quick scan checks the places malware usually hides and takes a minute or two.");
    } else if (last.complete === false) {
      renderHero("warn", "Your latest scan was incomplete", `Some files could not be checked ${relTime(last.when)}. Open History to see what was missed.`);
    } else if (attention && attention.length) {
      renderHero("warn", `${plural(attention.length, "item")} need${attention.length === 1 ? "s" : ""} attention`,
        `Latest scan was clean (${relTime(last.when)}). See the recommendations below.`);
    } else if (attention) {
      renderHero("ok", "You're protected", `Latest scan was clean (${relTime(last.when)}), and every protection check passed.`);
    } else {
      renderHero("ok", "Latest scan was clean", `${last.kind === "sweep" ? "System sweep" : "Scan"} of ${last.root}, ${relTime(last.when)}. Checking the rest of your protection…`);
    }
}
LOADERS.set("overview", loadOverview);
$("#heroQuick").addEventListener("click", () => {
  showView("sweep", { focus: false });
  $("#sweepQuick").checked = true;
  $("#sweepForm").requestSubmit();
});

function updateQuarantineCount(n) {
  const c = $("#navQuarantineCount");
  c.hidden = !n; c.textContent = String(n);
  c.setAttribute("aria-label", plural(n, "file"));
}
function updateProtectionCount(n) {
  const c = $("#navProtectionCount");
  c.hidden = !n; c.textContent = String(n);
  c.setAttribute("aria-label", `${n} need${n === 1 ? "s" : ""} attention`);
}

/* ---------- report rendering ---------- */
/* Three outcomes, never two: a scan that could not cover everything is
   "incomplete", not "clean" - and it says why. */
function reportState(report) {
  if (report.threats > 0) return "threats";
  const cov = report.coverage || {};
  if (cov.complete === false) return "incomplete";
  return "clean";
}

function coverageNotes(report) {
  const cov = report.coverage || {};
  const notes = [];
  if (report.stopped) notes.push(`Stopped early: ${report.stopped}.`);
  if (cov.unreadable_paths) notes.push(`${cov.unreadable_paths} path(s) could not be read.`);
  if (cov.read_or_stat_errors) notes.push(`${cov.read_or_stat_errors} file(s) could not be opened.`);
  if (cov.engine_errors) notes.push(`${cov.engine_errors} file(s) hit an engine error (verdict unknown).`);
  (cov.inactive_or_failed_engines || []).forEach((w) => notes.push(`Engine unavailable: ${w}`));
  if (cov.archive_members_skipped) notes.push(`${cov.archive_members_skipped} archive member(s) were not inspected (encrypted or over a safety limit).`);
  if (report.results_truncated) notes.push("Only the most severe results are listed; the full report is in History.");
  (report.advisories || []).forEach((a) => notes.push(a));
  return notes;
}

function renderSummary(report) {
  const state = reportState(report);
  // The badge shows the WORST verdict actually found, not a fixed "Critical".
  const worst = Math.max(3, ...(report.results || []).map((r) => r.verdict || 0));
  const head = state === "threats" ? [badge(Math.min(worst, 5)), `${report.threats} threat(s) found`]
    : state === "incomplete" ? [pill("medium", "Incomplete"), "Scan incomplete — not everything could be checked"]
    : [badge(0), "No threats found"];
  const cov = report.coverage || {};
  // tabindex -1: focus is moved here when a scan finishes, so keyboard and
  // screen-reader users land on the outcome instead of hunting for it.
  const card = el("div", { class: "summary-card " + state, tabindex: "-1", role: "group", "aria-label": "Scan result" },
    el("div", { class: "sc-head" }, head[0], el("span", { text: head[1] })),
    el("div", { class: "summary-grid" },
      el("span", {}, el("strong", { text: String(report.files_scanned) }), " scanned"),
      el("span", {}, el("strong", { text: String(report.files_skipped) }), " skipped"),
      cov.archives_opened ? el("span", {}, el("strong", { text: String(cov.archive_members_scanned) }), " inside archives") : null,
      el("span", {}, el("strong", { text: String(report.errors) }), " errors"),
      el("span", {}, el("strong", { text: (report.duration_seconds || 0).toFixed(1) + "s" }), " elapsed")));
  const notes = coverageNotes(report);
  if (!notes.length) return card;
  const list = el("ul", { class: "coverage-notes" });
  notes.forEach((n) => list.append(el("li", { text: n })));
  return el("div", { class: "summary-wrap" }, card, list);
}

const SIG_TEXT = {
  valid: "valid signature", unsigned: "not signed",
  invalid: "INVALID signature (file altered or signature broken)",
  untrusted: "signed, but the certificate is not trusted",
  adhoc: "ad-hoc signed (no publisher identity)",
  unsupported: "no platform signature scheme", unknown: "signature status could not be determined",
};
function contextLines(r) {
  const meta = r.meta || {};
  const lines = [];
  if (meta.binary) {
    const b = meta.binary;
    lines.push(["File type", [String(b.format || "?").toUpperCase(), b.arch || "", b.type || ""].join(" ").trim()]);
  }
  if (meta.signature) {
    const s = meta.signature;
    lines.push(["Signature", (SIG_TEXT[s.status] || s.status || "unknown") + (s.publisher ? ` — ${s.publisher}` : "")]);
  }
  if (meta.archive) {
    const a = meta.archive;
    lines.push(["Archive", `${a.members_scanned} member(s) inspected` + (a.members_skipped ? `, ${a.members_skipped} not inspected` : "")]);
  }
  if (r.sha256) lines.push(["SHA-256", r.sha256]);
  return lines;
}

function renderResultItem(r, jobId, index) {
  const item = el("div", { class: "result-item" });
  const box = el("div", { class: "result-findings" });
  const id = "res-" + Math.random().toString(36).slice(2);
  const chev = el("span", { class: "result-chev", html: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>' });
  const head = el("button", {
    class: "result-head", type: "button", "aria-expanded": "false", "aria-controls": id,
    onclick: () => { const o = item.classList.toggle("open"); head.setAttribute("aria-expanded", String(o)); },
  }, chev, badge(r.verdict), el("span", { class: "result-path", text: r.path }));
  box.id = id;
  for (const f of r.findings || []) {
    box.append(el("div", { class: "finding" },
      el("div", { class: "finding-row" }, badge(f.severity), el("span", { class: "finding-name", text: f.name }),
        el("span", { class: "finding-engine", text: `· ${f.engine}` })),
      el("div", { text: f.description })));
  }
  const ctx = contextLines(r);
  if (ctx.length) {
    const dl = el("dl", { class: "context" });
    ctx.forEach(([k, v]) => dl.append(el("dt", { text: k }), el("dd", { text: v })));
    box.append(el("div", { class: "finding" }, dl));
  }
  if (r.verdict >= 3 && jobId != null && index != null) {
    box.append(el("div", { class: "finding" },
      el("button", { class: "btn btn-danger btn-small", type: "button", "aria-label": `Quarantine this file: ${r.path}`,
        onclick: (e) => { e.stopPropagation(); quarantineResult(jobId, index, e.currentTarget); } }, "Quarantine this file")));
  }
  item.append(head, box);
  return item;
}

const SEV_INDEX = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };

function renderResults(container, report, jobId, minVerdict) {
  const threshold = minVerdict || 3;   // default: medium and up
  container.textContent = "";
  container.append(renderSummary(report));
  // Keep each result's original index so the server can look it up by handle.
  const flagged = (report.results || [])
    .map((r, i) => ({ r, i }))
    .filter((x) => x.r.verdict >= threshold)
    .sort((a, b) => b.r.verdict - a.r.verdict);
  if (!flagged.length) return;
  container.append(el("h2", { class: "results-heading", text: "Flagged files" }));
  flagged.forEach((x) => container.append(renderResultItem(x.r, jobId, x.i)));
}

function announce(report, noun) {
  const state = reportState(report);
  if (state === "threats") toast(`${report.threats} threat(s) found`, "error");
  else if (state === "incomplete") toast(`${noun} incomplete — see the notes for what was not checked`, "error");
  else toast(`${noun} complete — clean`, "success");
}

/* ---------- jobs ---------- */
const runningJobs = new Map();       // job id -> view key
function refreshJobPill() {
  const pill = $("#jobPill");
  pill.hidden = runningJobs.size === 0;
  if (!runningJobs.size) return;
  const [, view] = [...runningJobs.entries()][0];
  $("#jobPillText").textContent = runningJobs.size > 1 ? `${runningJobs.size} scans running` : (view === "sweep" ? "Sweep running" : "Scan running");
  pill.dataset.goto = view;
}

function progressBlock(wrap, label) {
  wrap.hidden = false; wrap.textContent = "";
  const cancel = el("button", { class: "btn btn-small", type: "button", disabled: "" }, "Cancel scan");
  // The visible counter is NOT a live region; srAnnounce() speaks a throttled copy.
  wrap.append(el("div", { class: "progress-line" },
    el("div", { class: "spinner", "aria-hidden": "true" }),
    el("span", { class: "progress-text", text: label }),
    el("span", { class: "progress-time", text: "" })), cancel);
  srAnnounce(label, true);
  return { text: $(".progress-text", wrap), time: $(".progress-time", wrap), cancel };
}
function armCancel(button, jobId, text) {
  button.disabled = false;
  button.addEventListener("click", async () => {
    button.disabled = true;
    text.textContent = "Stopping after the current file…";
    srAnnounce("Stopping the scan after the current file.", true);
    try { await api(`/api/job/${jobId}/cancel`, { method: "POST" }); }
    catch (_) { /* already finished - the next poll will show the result */ }
  });
}
async function pollJob(jobId, onProgress) {
  return new Promise((resolve, reject) => {
    const tick = async () => {
      try {
        const j = await api("/api/job/" + jobId);
        if (j.status === "running") onProgress(j);
        if (j.status === "done" || j.status === "cancelled") return resolve(j);
        if (j.status === "error") return reject(new Error(j.error || "job failed"));
        setTimeout(tick, 400);
      } catch (e) { reject(e); }
    };
    tick();
  });
}

const ERROR_HINTS = {
  "path not found": "Check that the file or folder exists and that the path is typed in full, for example C:\\Users\\you\\Downloads or /home/you/Downloads. Or choose Browse to pick it.",
  "too many concurrent scans": "Wait for a running scan to finish, or cancel it, then try again.",
  "invalid min_severity": "Choose a report level from the list.",
};
const fmtElapsed = (s) => (s >= 60 ? `${Math.floor(s / 60)}m ${Math.round(s % 60)}s` : `${Math.round(s)}s`);

async function runJob({ button, progress, startLabel, endpoint, payload, onDone, noun, errorBox, input, results, view }) {
  button.disabled = true;
  formError(errorBox, null, input);
  const ui = progressBlock(progress, startLabel);
  let stopping = false;
  let job = null;
  ui.cancel.addEventListener("click", () => { stopping = true; });
  try {
    ({ job } = await post(endpoint, payload));
    runningJobs.set(job, view); refreshJobPill();
    armCancel(ui.cancel, job, ui.text);
    const done = await pollJob(job, (j) => {
      ui.time.textContent = j.elapsed ? fmtElapsed(j.elapsed) : "";
      if (stopping) return;
      const line = `Scanning… ${j.count} files checked, ${j.threats} flagged`;
      ui.text.textContent = line;
      srAnnounce(line);
    });
    progress.hidden = true;
    onDone(done, job);
    statusCache = null; protectionCache = null;
    announce(done.report, noun);
    const summary = $(".summary-card", results);
    if (summary && currentView === view) summary.focus();
  } catch (err) {
    progress.hidden = true;
    // Say what went wrong AND what to do about it (SC 3.3.3).
    const hint = ERROR_HINTS[err.message] || "";
    const message = `${noun} could not run: ${err.message}.${hint ? " " + hint : ""}`;
    formError(errorBox, message, err.status === 400 ? input : null);
    toast(message, "error");
    if (currentView === view) (input || button).focus();
  }
  finally {
    button.disabled = false;
    if (job) { runningJobs.delete(job); refreshJobPill(); }
  }
}

$("#scanForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const path = $("#scanPath").value.trim(); if (!path) return;
  $("#scanResults").textContent = "";
  const level = $("#scanSeverity").value;
  runJob({
    button: $("#scanBtn"), progress: $("#scanProgress"), startLabel: "Starting scan…", noun: "Scan",
    errorBox: $("#scanError"), input: $("#scanPath"), results: $("#scanResults"), view: "scan",
    endpoint: "/api/scan",
    payload: { path, min_severity: level, save: true, online: $("#scanOnline").checked },
    onDone: (done, job) => renderResults($("#scanResults"), done.report, job, SEV_INDEX[level] || 3),
  });
});

$("#sweepForm").addEventListener("submit", (e) => {
  e.preventDefault();
  $("#sweepResults").textContent = ""; $("#sweepCategories").textContent = "";
  runJob({
    button: $("#sweepBtn"), progress: $("#sweepProgress"), startLabel: "Gathering targets…", noun: "Sweep",
    errorBox: $("#sweepError"), input: null, results: $("#sweepResults"), view: "sweep",
    endpoint: "/api/sweep",
    payload: { quick: $("#sweepQuick").checked, save: true, online: $("#sweepOnline").checked },
    onDone: (done, job) => {
      if (done.categories) {
        const box = $("#sweepCategories");
        done.categories.forEach((c) => box.append(el("div", { class: "stat" },
          el("div", { class: "stat-ico", html: ICON.scan, "aria-hidden": "true" }),
          el("div", {}, el("div", { class: "stat-num", text: String(c.files) }),
            el("div", { class: "stat-label", text: c.name }),
            el("div", { class: "stat-desc", text: c.description })))));
      }
      renderResults($("#sweepResults"), done.report, job);
    },
  });
});

async function quarantineResult(jobId, index, button) {
  try {
    await post("/api/quarantine/add", { job: jobId, index });
    if (button) { button.disabled = true; button.textContent = "Quarantined"; button.setAttribute("aria-label", "Quarantined"); }
    toast("File quarantined and isolated", "success");
  } catch (err) { toast("Quarantine failed: " + err.message, "error"); }
}

/* Common folders under the scan box. */
async function loadScanPlaces() {
  const box = $("#scanPlaces");
  if (box.childElementCount) return;
  try {
    const { places } = await api("/api/places");
    places.forEach((p) => box.append(el("button", {
      type: "button", class: "chip", "aria-label": `Scan ${p.name}: ${p.path}`, title: p.path,
      onclick: () => { $("#scanPath").value = p.path; formError($("#scanError"), null, $("#scanPath")); $("#scanPath").focus(); },
    }, icon("folder"), p.name)));
  } catch (_) { /* optional */ }
}
LOADERS.set("scan", loadScanPlaces);

/* ---------- history ---------- */
async function loadHistory() {
  closeReport(false);
  const box = $("#historyList"); box.textContent = "Loading…";
  try {
    const { entries } = await api("/api/history");
    box.textContent = "";
    if (!entries.length) { box.append(emptyNote("empty", "No saved scans yet.")); return; }
    const { table, tbody } = makeTable("Past scans and sweeps, most recent first.", ["When (UTC)", "Kind", "Target", "Files", "Result", "Report"]);
    entries.forEach((e) => tbody.append(el("tr", {},
      el("td", { text: fmtTime(e.when).replace(" ", " · ") }),
      el("td", { text: e.kind === "sweep" ? "Sweep" : "Scan" }),
      el("td", { class: "cell-path", text: e.root }),
      el("td", { text: String(e.files_scanned) }),
      el("td", {}, outcomeBadge(e)),
      el("td", {}, el("button", { type: "button", class: "btn btn-small", "aria-label": `View report: ${e.kind} of ${e.root}, ${fmtTime(e.when)}`,
        onclick: () => openReport(e) }, "View report")))));
    box.append(tableRegion(table, "Scan history table"));
  } catch (err) { loadError(box, "history", err); }
}
LOADERS.set("history", loadHistory);

let reportOpener = null;
async function openReport(entry) {
  reportOpener = document.activeElement;
  const body = $("#reportBody");
  body.textContent = "Loading…";
  $("#historyCard").hidden = true; $("#reportView").hidden = false;
  $("#reportTitle").textContent = `${entry.kind === "sweep" ? "System sweep" : "Scan"} — ${fmtTime(entry.when)} UTC`;
  $("#reportTitle").focus();
  try {
    const report = await api("/api/history/" + encodeURIComponent(entry.id));
    body.textContent = "";
    body.append(el("p", { class: "muted report-target", text: report.root || entry.root }));
    const wrap = el("div", { class: "results" });
    renderResults(wrap, report, null, 2);
    body.append(wrap);
  } catch (err) { loadError(body, "this report", err); }
}
function closeReport(restoreFocus = true) {
  $("#reportView").hidden = true; $("#historyCard").hidden = false;
  if (restoreFocus && reportOpener && reportOpener.isConnected) reportOpener.focus();
}
$("#reportBack").addEventListener("click", () => closeReport(true));

/* ---------- quarantine ---------- */
async function loadQuarantine() {
  const box = $("#quarantineList"); box.textContent = "Loading…";
  try {
    const { entries } = await api("/api/quarantine");
    const active = entries.filter((e) => !e.restored);
    updateQuarantineCount(active.length);
    box.textContent = "";
    if (!active.length) { box.append(emptyNote("quarantine", "Quarantine is empty.")); return; }
    const { table, tbody } = makeTable("Isolated files. Restore re-checks a file first, then returns it; delete is permanent.",
      ["When", "Verdict", "Original path", "Actions"]);
    active.forEach((e) => {
      const si = SEV.indexOf(e.verdict);
      tbody.append(el("tr", {},
        el("td", { text: (e.quarantined_at || "").slice(0, 10) }),
        el("td", {}, badge(si < 0 ? 4 : si)),
        el("td", { class: "cell-path", text: e.original_path }),
        el("td", {}, el("div", { class: "row-actions" },
          // Each row's buttons name the file they act on (SC 2.4.6 / 4.1.2).
          el("button", { class: "btn btn-small", type: "button", "aria-label": `Restore ${e.original_path}`, onclick: () => restoreEntry(e.id, e.original_path) }, "Restore"),
          el("button", { class: "btn btn-danger btn-small", type: "button", "aria-label": `Delete ${e.original_path} permanently`, onclick: () => confirmDelete(e.id, e.original_path) }, "Delete")))));
    });
    box.append(tableRegion(table, "Quarantined files table"));
  } catch (err) { loadError(box, "quarantine", err); }
}
LOADERS.set("quarantine", loadQuarantine);

/* Restore re-scans first. If the file is still detected, the server answers 409
   and we ask - restoring live malware should never be a single mis-click. */
async function restoreEntry(id, path, confirmed) {
  try {
    const r = await post("/api/quarantine/restore", { id, confirm: Boolean(confirmed) });
    toast("Restored to " + r.path, "success"); loadQuarantine();
  } catch (err) {
    if (err.status === 409 && err.data.needs_confirm && !confirmed) {
      const why = err.data.still_threat
        ? `"${path}" is STILL detected as a threat (${err.data.verdict}) by the current rules.`
        : `"${path}" could not be fully re-checked before restoring.`;
      openConfirm({
        title: "Restore anyway?", body: `${why} Restoring puts the file back where it was, where it can run.`,
        okLabel: "Restore anyway", onOk: () => restoreEntry(id, path, true),
      });
      return;
    }
    toast("Restore failed: " + err.message, "error");
  }
}
function confirmDelete(id, path) {
  openConfirm({
    title: "Delete permanently?", okLabel: "Delete",
    body: `Permanently delete the quarantined copy of "${path}"? This cannot be undone.`,
    onOk: async () => {
      try { await post("/api/quarantine/delete", { id }); toast("Deleted permanently", "success"); loadQuarantine(); }
      catch (err) { toast("Delete failed: " + err.message, "error"); }
    },
  });
}

/* ---------- protection ---------- */
const STATUS_WORD = { ok: "OK", attention: "Needs attention", info: "Note" };
async function loadProtectionView(force) {
  const box = $("#protectionChecks");
  const auditBox = $("#auditCard");
  if (!box.childElementCount || force) box.textContent = "Checking…";
  try {
    const data = await loadProtection(force);
    const checks = data.posture.checks;
    updateProtectionCount(checks.filter((c) => c.status === "attention").length);
    box.textContent = "";
    const order = { attention: 0, info: 2, ok: 1 };
    [...checks].sort((a, b) => order[a.status] - order[b.status]).forEach((c) => {
      const tone = c.status === "ok" ? "tone-ok" : c.status === "attention" ? "tone-warn" : "tone-info";
      box.append(el("div", { class: "check-item check-" + c.status },
        icon(c.status === "ok" ? "ok" : c.status === "attention" ? "attention" : "info", tone),
        el("div", { class: "ci-main" },
          el("div", { class: "ci-title" }, el("strong", { text: c.title }), el("span", { class: "sr-only", text: ` — ${STATUS_WORD[c.status] || c.status}` })),
          el("div", { class: "muted", text: c.detail }),
          c.advice && c.status !== "ok" && !actionFor(c) ? el("div", { class: "ci-advice" }, "From the command line: ", el("code", { text: c.advice })) : null),
        checkAction(c)));
    });
    const a = data.audit;
    auditBox.textContent = "";
    if (!a.enabled) {
      auditBox.append(el("p", { class: "muted", text: "The audit trail is off, so scans, quarantine actions and setting changes are not being recorded." }),
        el("button", { type: "button", class: "btn btn-small", "data-goto": "settings" }, "Turn it on in Settings"));
    } else {
      auditBox.append(el("p", { class: "audit-line" },
        a.ok ? pill("clean", "Intact") : pill("high", "Problem"),
        " ",
        a.ok ? `${plural(a.entries, "entry")}; the tamper-evident chain verifies.` : "The chain does not verify: " + (a.problems || []).join("; ")));
      if (a.recent && a.recent.length) {
        const { table, tbody } = makeTable("Most recent recorded actions.", ["When (UTC)", "Action", "From"]);
        a.recent.forEach((r) => tbody.append(el("tr", {},
          el("td", { text: fmtTime(r.ts) }), el("td", { text: r.event }), el("td", { text: r.source || "—" }))));
        auditBox.append(tableRegion(table, "Recent audit trail entries"));
      }
    }
  } catch (err) { loadError(box, "protection checks", err); }
}
LOADERS.set("protection", () => loadProtectionView(false));
$("#protectionRefresh").addEventListener("click", async () => {
  await loadProtectionView(true);
  toast("Protection checks updated", "success");
});

/* ---------- schedules ---------- */
const FREQ = { hourly: "Every hour", daily: "Every day", weekly: "Every week" };
async function loadSchedules() {
  const box = $("#scheduleList"); box.textContent = "Loading…";
  try {
    const { schedules, notes } = await api("/api/schedules");
    box.textContent = "";
    (notes || []).forEach((n) => box.append(el("p", { class: "notice notice-warn" }, el("strong", { text: "Scheduler: " }), n)));
    if (!schedules.length) { box.append(emptyNote("calendar", "No scheduled scans yet. Add one below.")); return; }
    const { table, tbody } = makeTable("Scans your operating system runs for you.", ["Name", "What", "When", "Status", "Actions"]);
    schedules.forEach((s) => {
      const h = s.health;
      const status = !h ? pill("info", "Unknown") : h.ok ? pill("clean", "Healthy") : pill("high", "Problem");
      const problems = h && h.problems && h.problems.length ? el("div", { class: "muted small", text: h.problems.join("; ") }) : null;
      tbody.append(el("tr", {},
        el("td", { text: s.name }),
        el("td", { class: "cell-path", text: s.kind === "sweep" ? `System sweep${s.quick ? " (quick)" : ""}` : `Scan ${s.target}` }),
        el("td", { text: `${FREQ[s.frequency] || s.frequency}${s.frequency === "hourly" ? "" : " at " + s.time}` }),
        el("td", {}, status, problems),
        el("td", {}, el("button", { type: "button", class: "btn btn-small btn-danger", "aria-label": `Remove schedule ${s.name}`,
          onclick: () => confirmRemoveSchedule(s.name) }, "Remove"))));
    });
    box.append(tableRegion(table, "Scheduled scans table"));
  } catch (err) { loadError(box, "schedules", err); }
}
LOADERS.set("schedules", loadSchedules);
function syncScheduleForm() {
  const scan = $("#schedKind").value === "scan";
  $("#schedTargetField").hidden = !scan;
  $("#schedTarget").required = scan;
  $("#schedQuickField").hidden = scan;
  $("#schedTime").disabled = $("#schedFrequency").value === "hourly";
}
$("#schedKind").addEventListener("change", syncScheduleForm);
$("#schedFrequency").addEventListener("change", syncScheduleForm);
syncScheduleForm();
$("#scheduleForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("#schedAdd"); btn.disabled = true;
  formError($("#scheduleError"), null, $("#schedName"));
  try {
    const kind = $("#schedKind").value;
    await post("/api/schedules/add", {
      name: $("#schedName").value.trim(), kind, target: kind === "scan" ? $("#schedTarget").value.trim() : "",
      frequency: $("#schedFrequency").value, time: $("#schedTime").value || "03:00",
      quick: kind === "sweep" && $("#schedQuick").checked, min_severity: $("#schedLevel").value,
    });
    toast(`Schedule "${$("#schedName").value.trim()}" added`, "success");
    protectionCache = null;
    loadSchedules();
  } catch (err) {
    const field = /name/.test(err.message) ? $("#schedName") : /folder|target/.test(err.message) ? $("#schedTarget") : null;
    formError($("#scheduleError"), `Could not add the schedule: ${err.message}.`, field);
    (field || btn).focus();
  } finally { btn.disabled = false; }
});
function confirmRemoveSchedule(name) {
  openConfirm({
    title: "Remove this schedule?", okLabel: "Remove",
    body: `Stop running the scheduled scan "${name}"? Past reports are kept.`,
    onOk: async () => {
      try { await post("/api/schedules/remove", { name }); toast("Schedule removed", "success"); protectionCache = null; loadSchedules(); }
      catch (err) { toast("Could not remove it: " + err.message, "error"); }
    },
  });
}

/* ---------- detection rules ---------- */
const ALGO = { "ed25519+ml-dsa-65": "Post-quantum hybrid (Ed25519 + ML-DSA-65)", ed25519: "Classical (Ed25519)" };
async function loadRules() {
  const engines = $("#engineList"), packs = $("#packList"), keys = $("#keyList");
  try {
    const data = await api("/api/rules");
    engines.textContent = "";
    const ul = el("ul", { class: "engine-list" });
    const ENGINE_NAMES = { yara: "YARA rules", hash: "Known-bad hashes", heuristics: "Heuristics", documents: "Document analysis", clamav: "ClamAV" };
    Object.entries(data.engines || {}).forEach(([name, detail]) => {
      const on = (data.active || []).includes(name);
      ul.append(el("li", {}, on ? pill("clean", "Active") : pill("info", "Not in use"),
        el("strong", { text: ENGINE_NAMES[name] || name }), el("span", { class: "muted", text: String(detail) })));
    });
    engines.append(ul, el("p", { class: "muted small" }, "Your own YARA rules and hash lists go in ", el("code", { text: data.user_rules_dir }), "."));

    packs.textContent = "";
    if (!data.packs.length) packs.append(emptyNote("file", "No rule packs installed. Warden's built-in rules are always used."));
    else {
      const { table, tbody } = makeTable("Installed rule packs.", ["Pack", "Version", "Signed by", "Rules", "Actions"]);
      data.packs.forEach((p) => tbody.append(el("tr", {},
        el("td", {}, el("strong", { text: p.name }), p.description ? el("div", { class: "muted small", text: p.description }) : null),
        el("td", { text: `v${p.version}${p.active ? "" : " (inactive)"}` }),
        el("td", {}, p.key_id ? el("span", { text: `${p.signer || "key"} · ${ALGO[p.algorithm] || p.algorithm || ""}` }) : pill("medium", "Unsigned")),
        el("td", { text: String(p.files) }),
        el("td", {}, el("div", { class: "row-actions" },
          el("button", { type: "button", class: "btn btn-small", "aria-label": `Roll back ${p.name}`, onclick: () => packAction("rollback", p.name) }, "Roll back"),
          el("button", { type: "button", class: "btn btn-small btn-danger", "aria-label": `Remove ${p.name}`, onclick: () => packAction("remove", p.name) }, "Remove"))))));
      packs.append(tableRegion(table, "Rule packs table"));
    }

    keys.textContent = "";
    if (data.require_pq) keys.append(el("p", { class: "notice" }, el("strong", { text: "Post-quantum only: " }), "only hybrid Ed25519 + ML-DSA-65 keys can be trusted (change this in Settings)."));
    if (!data.keys.length) keys.append(emptyNote("shield", "No trusted publishers. Rule packs can only be installed from a publisher you trust."));
    else {
      const { table, tbody } = makeTable("Publishers whose rule packs Warden accepts.", ["Name", "Key ID", "Type", "Added", "Actions"]);
      data.keys.forEach((k) => tbody.append(el("tr", {},
        el("td", { text: k.name || "(no name)" }), el("td", {}, el("code", { text: k.key_id })),
        el("td", { text: ALGO[k.algorithm] || k.algorithm }), el("td", { text: (k.added || "").slice(0, 10) }),
        el("td", {}, el("button", { type: "button", class: "btn btn-small btn-danger", "aria-label": `Stop trusting ${k.name || k.key_id}`,
          onclick: () => confirmUntrust(k) }, "Stop trusting")))));
      keys.append(tableRegion(table, "Trusted publishers table"));
    }
  } catch (err) { loadError(engines, "detection rules", err); }
}
LOADERS.set("rules", loadRules);
function packAction(action, name) {
  const remove = action === "remove";
  openConfirm({
    title: remove ? `Remove ${name}?` : `Roll back ${name}?`, okLabel: remove ? "Remove" : "Roll back",
    body: remove ? `Stop using the "${name}" rule pack and delete it.` : `Go back to the previously installed version of "${name}".`,
    onOk: async () => {
      try { await post("/api/rules/" + action, { name }); toast(remove ? "Rule pack removed" : "Rolled back", "success"); loadRules(); }
      catch (err) { formError($("#rulesError"), err.message, null); toast(err.message, "error"); }
    },
  });
}
$("#packForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("#packInstall"); btn.disabled = true;
  formError($("#rulesError"), null, $("#packPath"));
  try {
    const { pack } = await post("/api/rules/install", { path: $("#packPath").value.trim() });
    toast(`Installed ${pack.name} v${pack.version}`, "success");
    $("#packPath").value = "";
    loadRules();
  } catch (err) {
    formError($("#rulesError"), `Could not install the pack: ${err.message}.`, $("#packPath"));
    $("#packPath").focus();
  } finally { btn.disabled = false; }
});
$("#trustForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const key = $("#trustKey").value.trim();
  if (!key) return;
  openConfirm({
    title: "Trust this publisher?", okLabel: "Trust",
    body: "Rule packs signed with this key will be installed and used in every scan. Only continue if you got the key directly from its publisher.",
    onOk: async () => {
      formError($("#trustError"), null, $("#trustKey"));
      try {
        const { key_id } = await post("/api/rules/trust", { key, label: $("#trustLabel").value.trim() });
        toast(`Trusted key ${key_id}`, "success");
        $("#trustKey").value = ""; $("#trustLabel").value = "";
        loadRules();
      } catch (err) {
        formError($("#trustError"), `Could not trust the key: ${err.message}.`, $("#trustKey"));
        $("#trustKey").focus();
      }
    },
  });
});
function confirmUntrust(k) {
  openConfirm({
    title: "Stop trusting this publisher?", okLabel: "Stop trusting",
    body: `New rule packs signed by ${k.name || k.key_id} will be refused. Packs already installed stay until you remove them.`,
    onOk: async () => {
      try { await post("/api/rules/untrust", { key_id: k.key_id }); toast("Key removed", "success"); loadRules(); }
      catch (err) { toast(err.message, "error"); }
    },
  });
}

/* ---------- settings ---------- */
async function loadSettings() {
  const box = $("#settingsList");
  try {
    const data = await api("/api/settings");
    box.textContent = "";
    data.groups.forEach(([gid, gname]) => {
      const items = data.settings.filter((s) => s.group === gid);
      if (!items.length) return;
      const fs = el("fieldset", { class: "card settings-group" }, el("legend", { class: "card-legend", text: gname }));
      items.forEach((s) => fs.append(settingRow(s)));
      if (gid === "privacy") {
        fs.append(el("div", { class: "setting-row" }, el("div", { class: "sr-text" },
          el("span", { class: "sr-label", text: "VirusTotal API key" }),
          el("span", { class: "field-hint" }, data.virustotal_key_set
            ? "A key is stored in your operating system's secret store. "
            : "No key is set. ",
            "Keys are managed from the command line (", el("code", { text: "warden config set-vt-key" }), ") so they never pass through this page.")),
          data.virustotal_key_set ? pill("clean", "Set") : pill("info", "Not set")));
      }
      box.append(fs);
    });
    box.append(el("p", { class: "muted small" }, "Your data (history, quarantine, settings) is in ", el("code", { text: data.data_dir }), "."));
  } catch (err) { loadError(box, "settings", err); }
}
LOADERS.set("settings", loadSettings);
function settingRow(s) {
  const id = "set-" + s.key, hint = id + "-hint";
  const row = el("div", { class: "setting-row" });
  const changed = s.value !== s.default;
  const text = el("div", { class: "sr-text" },
    el("label", { for: id, class: "sr-label", text: s.label }),
    el("span", { id: hint, class: "field-hint", text: s.help + (changed ? "" : " (default)") }));
  if (s.type === "bool") {
    const box = el("input", { type: "checkbox", id, "aria-describedby": hint });
    box.checked = Boolean(s.value);
    box.addEventListener("change", () => saveSetting(s, box.checked, box));
    row.append(box, text);
  } else {
    const scale = s.scale || 1;
    const input = el("input", { type: "number", id, class: "num-input", "aria-describedby": hint, min: s.min != null ? String(s.min) : null, step: "1", inputmode: "numeric" });
    input.value = String(Math.round(s.value / scale));
    const save = el("button", { type: "button", class: "btn btn-small", "aria-label": `Save ${s.label}` }, "Save");
    const commit = () => {
      const n = Number(input.value);
      if (!Number.isInteger(n) || (s.min != null && n < s.min)) {
        formError($("#settingsError"), `${s.label} must be a whole number${s.min != null ? ` of at least ${s.min}` : ""}.`, input);
        input.focus(); return;
      }
      saveSetting(s, n * scale, input);
    };
    save.addEventListener("click", commit);
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); commit(); } });
    row.append(text, el("div", { class: "num-wrap" }, input, s.unit ? el("span", { class: "unit", text: s.unit }) : null, save));
  }
  return row;
}
async function saveSetting(s, value, input) {
  formError($("#settingsError"), null, input);
  try {
    const r = await post("/api/settings", { key: s.key, value });
    s.value = r.value;
    if (input.type === "number") input.value = String(Math.round(r.value / (s.scale || 1)));
    const hint = document.getElementById(input.id + "-hint");
    if (hint) hint.textContent = s.help + (s.value === s.default ? " (default)" : "");
    toast(`${s.label}: saved`, "success");
    srAnnounce(`${s.label} saved.`, true);
    statusCache = null; protectionCache = null;
    if (s.key === "offline") loadStatus();
  } catch (err) {
    if (input.type === "checkbox") input.checked = !value;
    formError($("#settingsError"), `${s.label} was not changed: ${err.message}.`, input);
    input.focus();
  }
}

/* ---------- about ---------- */
async function loadAbout() {
  const facts = $("#aboutFacts");
  try {
    const a = await api("/api/about");
    $("#aboutVersion").textContent = "v" + a.version;
    facts.textContent = "";
    [["Version", a.version], ["Network", a.offline ? "Offline mode — Warden never uses the network" : "Online lookups only when you turn them on"],
     ["Secure connections", a.tls && a.tls.summary], ["Your data", a.data_dir]]
      .forEach(([k, v]) => { if (v) facts.append(el("dt", { text: k }), el("dd", { text: v })); });
    $("#updateCheck").disabled = Boolean(a.offline);
    if (a.offline && !$("#updateResult").textContent) $("#updateResult").textContent = "Offline mode is on, so update checks are turned off.";
  } catch (err) { loadError(facts, "details", err); }
}
LOADERS.set("about", loadAbout);
$("#updateCheck").addEventListener("click", async () => {
  const btn = $("#updateCheck"), out = $("#updateResult");
  btn.disabled = true; out.textContent = "Checking GitHub…";
  try {
    const r = await post("/api/update-check", {});
    out.textContent = "";
    if (r.newer) {
      out.append(el("strong", { text: `Warden ${r.latest} is available` }), ` (you have ${r.current}). `,
        el("a", { href: r.url, target: "_blank", rel: "noopener" }, "Download it", el("span", { class: "sr-only", text: " (opens in a new tab)" })),
        ", or run the installer again to upgrade.");
      $("#navUpdateDot").hidden = false;
    } else {
      out.textContent = `You have the latest version (${r.current}).`;
      $("#navUpdateDot").hidden = true;
    }
  } catch (err) { out.textContent = "Could not check: " + err.message + "."; }
  finally { btn.disabled = false; }
});

/* ---------- dialogs (confirm + folder chooser) ---------- */
let modalOpener = null, pendingOk = null, openBackdrop = null;
function openDialog(backdrop, focusTarget) {
  modalOpener = document.activeElement;
  openBackdrop = backdrop;
  backdrop.hidden = false;
  // Take the page behind the dialog out of the tab order and the
  // accessibility tree while it is open.
  $(".app").inert = true;
  $(".skip-link").inert = true;
  focusTarget.focus();
  document.addEventListener("keydown", modalKeydown);
}
function closeModal() {
  if (!openBackdrop) return;
  openBackdrop.hidden = true; openBackdrop = null;
  document.removeEventListener("keydown", modalKeydown);
  $(".app").inert = false;
  $(".skip-link").inert = false;
  if (modalOpener && modalOpener.focus) modalOpener.focus();
  pendingOk = null;
}
function modalKeydown(e) {
  if (e.key === "Escape") { e.preventDefault(); closeModal(); return; }
  if (e.key === "Tab" && openBackdrop) {
    const f = $$('button,[href],input,select,textarea,[tabindex]:not([tabindex="-1"])', openBackdrop).filter((n) => !n.disabled && n.offsetParent !== null);
    if (!f.length) return;
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
}
function openConfirm({ title, body, okLabel, onOk }) {
  $("#confirmTitle").textContent = title;
  $("#confirmBody").textContent = body;
  $("#confirmOk").textContent = okLabel;
  pendingOk = onOk;
  openDialog($("#confirmBackdrop"), $("#confirmCancel"));
}
$("#confirmCancel").addEventListener("click", closeModal);
$$(".modal-backdrop").forEach((b) => b.addEventListener("click", (e) => { if (e.target === b) closeModal(); }));
$("#confirmOk").addEventListener("click", () => { const fn = pendingOk; closeModal(); if (fn) fn(); });

/* Folder / file chooser: lists names only (the server never reads a file to
   show it), so it is safe to look around before choosing. */
const browse = { target: null, files: false, path: null, parent: null };
async function browseTo(path) {
  const list = $("#browseList");
  formError($("#browseError"), null, null);
  try {
    const data = await post("/api/browse", { path: path || null, files: browse.files });
    browse.path = data.path; browse.parent = data.parent;
    $("#browsePath").textContent = data.path || "This computer";
    $("#browseUp").disabled = !data.path;
    $("#browseSelect").disabled = !data.path;
    const places = $("#browsePlaces");
    if (!places.childElementCount) {
      places.append(el("button", { type: "button", class: "place", onclick: () => browseTo(null) }, icon("drive"), "This computer"));
      (data.places || []).forEach((p) => places.append(el("button", { type: "button", class: "place", title: p.path, onclick: () => browseTo(p.path) }, icon("folder"), p.name)));
    }
    list.textContent = "";
    if (!data.entries.length) list.append(el("li", { class: "muted browse-empty", text: "This folder is empty." }));
    data.entries.forEach((e) => list.append(el("li", {}, el("button", {
      type: "button", class: "browse-entry" + (e.dir ? "" : " is-file"),
      "aria-label": e.dir ? `Open folder ${e.name}` : `Choose file ${e.name}`,
      onclick: () => (e.dir ? browseTo(e.path) : chooseBrowsed(e.path)),
    }, icon(e.dir ? (data.path ? "folder" : "drive") : "file"), el("span", { text: e.name })))));
    if (data.truncated) list.append(el("li", { class: "muted browse-empty", text: "Only the first 1,000 items are shown." }));
    const first = $(".browse-entry", list);
    (first || $("#browseCancel")).focus();
  } catch (err) {
    formError($("#browseError"), err.message, null);
  }
}
function chooseBrowsed(path) {
  const input = $("#" + browse.target);
  closeModal();
  if (input) { input.value = path; input.dispatchEvent(new Event("input")); input.focus(); }
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-browse]");
  if (!b) return;
  browse.target = b.dataset.browse;
  browse.files = b.dataset.browseFiles === "1";
  $("#browseTitle").textContent = browse.files ? "Choose a file or folder" : "Choose a folder";
  $("#browseSelect").textContent = "Use this folder";
  const current = ($("#" + browse.target) || {}).value || "";
  openDialog($("#browseBackdrop"), $("#browseCancel"));
  browseTo(current.trim() || null).then(() => {
    if (!browse.path && current) browseTo(null);
  });
});
$("#browseUp").addEventListener("click", () => browseTo(browse.parent));
$("#browseCancel").addEventListener("click", closeModal);
$("#browseSelect").addEventListener("click", () => { if (browse.path) chooseBrowsed(browse.path); });

/* ---------- quit ---------- */
$("#quitBtn").addEventListener("click", () => {
  openConfirm({
    title: "Quit Warden?", okLabel: "Quit Warden",
    body: "This stops Warden on this computer. Any scan that is running will be stopped. Scheduled scans still run. You can start Warden again from its shortcut.",
    onOk: async () => {
      try { await api("/api/shutdown", { method: "POST" }); } catch (_) { /* the server is going away */ }
      $(".app").hidden = true;
      $(".skip-link").hidden = true;
      const stopped = $("#stoppedScreen");
      stopped.hidden = false;
      $("#stoppedTitle").focus();
      document.title = "Warden has stopped";
    },
  });
});

/* ---------- boot ---------- */
// Closing Warden's own window quits Warden. The page keeps one request open
// to the server; when the window closes, that connection drops and Warden
// quits a few seconds later (a reload reconnects in time, so it does not).
async function stayConnected() {
  let failures = 0;
  while (failures < 5) {
    try {
      const r = await api("/api/alive", { method: "POST", body: "{}" });
      if (r && r.watch === false) return;      // opened in a normal tab: nothing to do
      failures = 0;
    } catch (_) {
      failures += 1;
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }
}
stayConnected();
window.addEventListener("pagehide", () => {
  try {
    fetch("/api/closing", { method: "POST", keepalive: true, body: "{}",
                            headers: { "X-Warden-Token": TOKEN, "Content-Type": "application/json" } });
  } catch (_) { /* nothing to do: the page is going away */ }
});

(async function () {
  await loadStatus();
  const start = (location.hash || "").slice(1);
  showView(isView(start) ? start : "overview", { focus: false });
})();
