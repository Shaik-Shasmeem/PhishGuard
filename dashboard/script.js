"use strict";
const $ = (id) => document.getElementById(id);
const LAYER_LABEL = { url: "URL", email_header: "Email sender", link: "Links in the email", message_content: "Message wording", impersonation: "Impersonation", ml: "ML model" };
const LAYERS = ["url", "email_header", "link", "message_content", "impersonation", "ml"];
const VERDICT = {
  safe: { headline: "Looks safe", sub: "No strong signs of fraud found." },
  suspicious: { headline: "Be careful", sub: "Some warning signs. Do not click or reply until verified." },
  malicious: { headline: "Scam \u2014 don\u2019t trust this", sub: "Strong signs of phishing. Do not click, reply or share anything." },
};
const THRESH = { suspicious: 30, malicious: 65 }; // display only; the server decides the verdict

const EXAMPLES = [
  { tag: "url", label: "Lookalike domain", type: "auto", text: "http://paypa1-secure-login.top/verify/account" },
  { tag: "url", label: "IP-address URL", type: "auto", text: "http://192.168.44.12/login/update.php" },
  { tag: "sms", label: "SBI KYC SMS", type: "sms",
    text: "Dear SBI customer, your YONO account will be blocked today. Update your KYC immediately at http://sbi-kyc-update.xyz/login and share the OTP to avoid suspension." },
  { tag: "sms", label: "No-link OTP scam SMS", type: "sms",
    text: "Your SBI account is blocked. Share the OTP sent to your mobile to reactivate immediately." },
  { tag: "email", label: "Fake Amazon email", type: "email",
    text: 'From: "Amazon Support" <order-update@mail-secure-help.top>\nTo: you@example.com\nSubject: Action required: your Amazon account is on hold\nContent-Type: text/plain\n\nDear customer,\n\nWe could not verify your payment method. Confirm your card details within 24 hours at http://amazon-verify-account.top/login or your account will be closed.\n\nAmazon Support' },
  { tag: "sms", label: "Legit bank OTP", type: "sms",
    text: "123456 is your OTP for login to HDFC Bank NetBanking. Valid for 5 minutes. Do not share this OTP with anyone. Bank staff will never ask for it." },
  { tag: "email", label: "Legit delivery email", type: "email",
    text: 'From: "Flipkart" <noreply@flipkart.com>\nTo: you@example.com\nSubject: Your order has shipped\nContent-Type: text/plain\n\nHi, your order #OD123456 has shipped and arrives on Friday.\nTrack it at https://www.flipkart.com/account/orders' },
];

/* ---------- theme (Simple light / Console dark), remembered in localStorage ---------- */
const THEME_KEY = "phishguard.theme";
function currentTheme() { return document.documentElement.getAttribute("data-theme") === "simple" ? "simple" : "console"; }
function setTheme(t, save) {
  document.documentElement.setAttribute("data-theme", t);
  if (save) { try { localStorage.setItem(THEME_KEY, t); } catch (_) {} }
  document.querySelectorAll("[data-set-theme]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.setTheme === t)));
}
document.querySelectorAll("[data-set-theme]").forEach((b) => { b.onclick = () => setTheme(b.dataset.setTheme, true); });
setTheme(currentTheme(), false);

/* ---------- language (EN / తెలుగు / हिंदी) ---------- */
const LANG_KEY = "phishguard.lang", LANGS = ["en", "te", "hi"];
let lang = "en", I18N = null, lastResult = null;
try { const v = localStorage.getItem(LANG_KEY); if (LANGS.includes(v)) lang = v; } catch (_) {}
const T = (id, fallback = "") => { const m = I18N && I18N.messages[id]; return (m && (m[lang] || m.en)) || fallback; };

/* ---------- helpers ---------- */
function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v; else if (k === "text") e.textContent = v; else e.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) e.append(k);
  return e;
}
async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) {
    let msg = r.status + " " + r.statusText;
    try { const j = await r.json(); if (j.detail) msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch (_) {}
    throw new Error(msg);
  }
  return r.json();
}
const i18nReady = api("/advice/i18n").then((t) => { I18N = t; }).catch(() => {}); // English from the result still works if this fails
const clamp = (n, a, b) => Math.max(a, Math.min(b, n));

/* highlighted_text is server-escaped HTML containing only <mark title>.
   Rebuild it through an inert DOM so nothing else can ever reach the page. */
function renderHighlight(target, html) {
  target.replaceChildren();
  const doc = new DOMParser().parseFromString(html || "", "text/html");
  (function walk(src, dst) {
    for (const n of src.childNodes) {
      if (n.nodeType === 3) dst.append(document.createTextNode(n.textContent));
      else if (n.nodeName === "MARK") {
        const m = el("mark", { title: n.getAttribute("title") || "", tabindex: "0" });
        walk(n, m); dst.append(m);
      } else walk(n, dst); // unknown element: keep its text only
    }
  })(doc.body, target);
}

/* ---------- tabs ---------- */
function showTab(name) {
  for (const [t, p] of [["analyse", "page-analyse"], ["dash", "page-dash"]]) {
    $("tab-" + t).setAttribute("aria-selected", String(t === name));
    $(p).hidden = t !== name;
  }
  if (name === "dash") loadDashboard();
}
$("tab-analyse").onclick = () => showTab("analyse");
$("tab-dash").onclick = () => showTab("dash");

/* ---------- analyse page ---------- */
for (const ex of EXAMPLES) {
  const b = el("button", { type: "button", class: "ex" }, el("em", { text: ex.tag }), ex.label);
  b.onclick = () => {
    $("input").value = ex.text;
    document.querySelector(`input[name=type][value=${ex.type}]`).checked = true;
    run();
  };
  $("example-list").append(b);
}

function paintVerdict(r) {
  const v = VERDICT[r.verdict] || VERDICT.safe;
  const box = $("verdict");
  box.className = "verdict " + r.verdict;
  const sentence = el("div", { class: "sub", lang, text: T("verdict_" + r.verdict, v.sub) });
  box.replaceChildren(el("div", { class: "label", text: r.verdict }),
    el("div", { class: "tech", text: `score ${r.risk_score}/100 \u00b7 ${r.input_type}` }),
    el("div", { class: "headline", text: v.headline }), sentence);
  const rb = $("report-btn");
  rb.textContent = T("download_report", "Download report");
  rb.lang = lang;
  rb.hidden = !r.history_id;
}

/* ---------- "How it works" strip ---------- */
const FLOW = [
  { name: "Link", layers: ["url", "link"], desc: "Is the web address a fake, a lookalike, or hiding something?" },
  { name: "Sender", layers: ["email_header"], desc: "Who really sent this email, and does it match the name shown?" },
  { name: "Wording", layers: ["message_content", "impersonation"], desc: "Does the text pressure you or ask for an OTP, PIN or payment?" },
  { name: "ML", layers: ["ml"], desc: "A trained model rates how much the text reads like past scams." },
];
const flowCards = FLOW.map((c) => {
  const cnt = el("span", { class: "cnt" });
  const card = el("li", { class: "flow-card" }, el("h3", {}, c.name, cnt), el("p", { text: c.desc }));
  $("flow-list").append(card);
  return { ...c, card, cnt };
});
function updateFlow(findings) {
  for (const c of flowCards) {
    const n = findings.filter((f) => c.layers.includes(f.layer)).length;
    c.card.classList.toggle("on", n > 0);
    c.card.classList.toggle("off", n === 0);
    c.cnt.textContent = n === 0 ? "nothing found" : n + (n === 1 ? " finding" : " findings");
  }
}

/* ---------- score + meter animation (~600 ms; none if the user prefers reduced motion) ---------- */
let animToken = 0;
function animateScore(score) {
  const target = clamp(score, 0, 100), fill = $("meter-fill"), num = $("score"), token = ++animToken, D = 600;
  const finish = () => { num.textContent = target; fill.style.width = target + "%"; };
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) { finish(); return; }
  num.textContent = "0"; fill.style.width = "0%";
  const t0 = performance.now();
  const step = (now) => {
    if (token !== animToken) return;
    const p = Math.min(1, (now - t0) / D), e = 1 - Math.pow(1 - p, 3);
    num.textContent = Math.round(target * e); fill.style.width = target * e + "%";
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
  setTimeout(() => { if (token === animToken) finish(); }, D + 150); // in case the tab was in the background
}

function renderResult(r) {
  lastResult = r;
  paintVerdict(r);
  const m = $("meter");
  m.setAttribute("aria-valuenow", r.risk_score);
  m.setAttribute("aria-valuetext", r.risk_score + " out of 100, " + r.verdict);
  m.style.setProperty("--c", `var(--${r.verdict === "safe" ? "safe" : r.verdict === "suspicious" ? "warn" : "bad"})`);
  $("tick-s").style.left = THRESH.suspicious + "%";
  $("tick-m").style.left = THRESH.malicious + "%";
  renderAdvice($("advice"), $("advice-list"), r, $("advice-h"));
  $("highlight").className = "highlight " + r.verdict;
  renderHighlight($("highlight"), r.highlighted_text);
  renderFindings($("findings"), r.findings);
  $("findings-count").textContent = r.findings.length + " total";
  updateFlow(r.findings);
  $("empty").hidden = true;
  $("result").hidden = false;
  animateScore(r.risk_score);
}

function renderAdvice(box, list, r, heading) {
  list.replaceChildren();
  if (!r.advice || !r.advice.length) { box.hidden = true; return; } // older history entries have no advice
  box.className = "advice " + r.verdict;
  // Tips carry stable ids; show them in the chosen language. Without ids or the table, fall back to the English text.
  const texts = I18N && r.advice_ids && r.advice_ids.length ? r.advice_ids.map((id, i) => T(id, r.advice[i])) : r.advice;
  const useLang = I18N && r.advice_ids && r.advice_ids.length ? lang : "en";
  for (const t of texts) list.append(el("li", { lang: useLang, text: t }));
  if (heading) { heading.textContent = T("what_to_do", "What should I do?"); heading.lang = lang; }
  box.hidden = false;
}

function openReport(id) { window.open(`report.html?id=${encodeURIComponent(id)}&lang=${lang}`, "_blank", "noopener"); }
$("report-btn").onclick = () => { if (lastResult && lastResult.history_id) openReport(lastResult.history_id); };

function setLang(l) {
  if (!LANGS.includes(l)) return;
  lang = l;
  try { localStorage.setItem(LANG_KEY, l); } catch (_) {}
  document.querySelectorAll(".lang button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.lang === l)));
  if (lastResult) { paintVerdict(lastResult); renderAdvice($("advice"), $("advice-list"), lastResult, $("advice-h")); }
}
document.querySelectorAll(".lang button").forEach((b) => { b.onclick = () => setLang(b.dataset.lang); });
document.querySelectorAll(".lang button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.lang === lang)));

/* Character-level alignment (edit-distance backtrace) -> which positions differ in each string. */
function diffChars(a, b) {
  const n = a.length, m = b.length, d = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
  for (let i = 0; i <= n; i++) d[i][0] = i;
  for (let j = 0; j <= m; j++) d[0][j] = j;
  for (let i = 1; i <= n; i++) for (let j = 1; j <= m; j++)
    d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  const da = new Array(n).fill(false), db = new Array(m).fill(false);
  let i = n, j = m;
  while (i > 0 || j > 0) {
    if (i > 0 && j > 0 && d[i][j] === d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)) {
      if (a[i - 1] !== b[j - 1]) { da[i - 1] = true; db[j - 1] = true; }
      i--; j--;
    } else if (i > 0 && d[i][j] === d[i - 1][j] + 1) { da[i - 1] = true; i--; }
    else { db[j - 1] = true; j--; }
  }
  return [da, db];
}
function diffCode(s, flags) {
  const c = el("code");
  let run = "", on = false;
  const flush = () => { if (run) c.append(on ? el("span", { class: "d", text: run }) : document.createTextNode(run)); run = ""; };
  [...s].forEach((ch, i) => { if (flags[i] !== on) { flush(); on = flags[i]; } run += ch; });
  flush();
  return c;
}
function renderSpot(target, findings) {
  const seen = new Set();
  for (const f of findings) {
    if (!f.compare_from || !f.compare_to) continue;
    const key = f.compare_from + "|" + f.compare_to;
    if (seen.has(key)) continue;
    seen.add(key);
    const [da, db] = diffChars(f.compare_from.toLowerCase(), f.compare_to.toLowerCase());
    const sr = f.compare_from === f.compare_to ? "" : "Differences are marked.";
    target.append(el("div", { class: "spot" },
      el("h3", { text: "Spot the difference" }),
      el("div", { class: "spot-pair", role: "group", "aria-label": `Fake domain ${f.compare_from} versus real domain ${f.compare_to}. ${sr}` },
        el("div", { class: "fake" }, el("small", { text: "Fake (this message)" }), diffCode(f.compare_from, da)),
        el("div", { class: "real" }, el("small", { text: "Real brand" }), diffCode(f.compare_to, db)))));
  }
}

function renderFindings(target, findings) {
  target.replaceChildren();
  renderSpot(target, findings);
  if (!findings.length) { target.append(el("div", { class: "none", text: "No findings. Nothing suspicious was detected." })); return; }
  const groups = new Map();
  for (const f of findings) { if (!groups.has(f.layer)) groups.set(f.layer, []); groups.get(f.layer).push(f); }
  const order = [...LAYERS.filter((l) => groups.has(l)), ...[...groups.keys()].filter((l) => !LAYERS.includes(l))];
  for (const layer of order) {
    const fs = groups.get(layer).sort((a, b) => b.weight - a.weight);
    const tbody = el("tbody");
    for (const f of fs) {
      tbody.append(el("tr", {},
        el("td", { class: "ind", text: f.indicator }),
        el("td", { text: f.evidence }),
        el("td", { class: "w" }, el("span", { class: "wbar", "aria-hidden": "true" }, el("i", { style: `width:${clamp(f.weight, 0, 100)}%` })), String(f.weight))));
    }
    const table = el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Indicator" }), el("th", { text: "Evidence" }), el("th", { text: "Weight" }))), tbody);
    target.append(el("div", { class: "layer" }, el("h3", {}, LAYER_LABEL[layer] || layer.replace("_", " "), el("span", { text: fs.length + (fs.length === 1 ? " finding" : " findings") })), table));
  }
}

/* Scroll so the "How it works" strip (which shows which checks fired) is at the top, just under the sticky header,
   with the verdict card directly beneath it. */
function scrollToVerdict() {
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const top = $("flow").getBoundingClientRect().top + window.scrollY - document.querySelector("header.top").offsetHeight - 12;
  window.scrollTo({ top: Math.max(0, top), behavior: reduce ? "auto" : "smooth" });
}

async function run() {
  const text = $("input").value;
  const err = $("error");
  err.hidden = true;
  if (!text.trim()) { err.textContent = "Paste something to analyse first."; err.hidden = false; return; }
  const type = document.querySelector("input[name=type]:checked").value;
  $("go").disabled = true;
  try {
    await i18nReady;
    renderResult(await api("/analyze", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ input: text, input_type: type }) }));
    scrollToVerdict();
  } catch (e) {
    $("result").hidden = true;
    err.textContent = "Analysis failed: " + e.message; err.hidden = false;
  } finally { $("go").disabled = false; }
}
$("form").addEventListener("submit", (e) => { e.preventDefault(); run(); });

/* ---------- dashboard page ---------- */
const COLORS = { safe: "var(--safe)", suspicious: "var(--warn)", malicious: "var(--bad)" };

function barChart(dist) {
  const W = 460, H = 220, pl = 28, pb = 28, pt = 18, n = dist.length;
  const max = Math.max(1, ...dist.map((d) => d.count));
  const bw = (W - pl) / n, ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Risk score distribution: " + dist.map((d) => `${d.range}: ${d.count}`).join(", "));
  const add = (tag, a, text) => { const e = document.createElementNS(ns, tag); for (const k in a) e.setAttribute(k, a[k]); if (text != null) e.textContent = text; svg.append(e); return e; };
  add("line", { x1: pl, x2: W, y1: H - pb, y2: H - pb, class: "axis" });
  dist.forEach((d, i) => {
    const h = (d.count / max) * (H - pb - pt), x = pl + i * bw + 8, y = H - pb - h;
    const lo = parseInt(d.range, 10);
    const cls = lo >= THRESH.malicious - 5 ? "bar-bad" : lo >= THRESH.suspicious - 10 ? "bar-warn" : "bar-safe";
    const rect = add("rect", { x, y, width: bw - 16, height: Math.max(h, d.count ? 1 : 0), class: cls });
    rect.append(Object.assign(document.createElementNS(ns, "title"), { textContent: `${d.range}: ${d.count}` }));
    add("text", { x: x + (bw - 16) / 2, y: y - 5, "text-anchor": "middle", class: "val" }, d.count);
    add("text", { x: x + (bw - 16) / 2, y: H - 10, "text-anchor": "middle" }, d.range);
  });
  return svg;
}

async function loadDashboard() {
  const derr = $("dash-error");
  derr.hidden = true;
  try {
    const s = await api("/stats");
    const tile = (cls, label, val) => el("div", { class: "tile " + cls }, el("b", { text: String(val) }), el("span", { text: label }));
    $("tiles").replaceChildren(tile("", "analyses", s.total_analyses), tile("safe", "safe", s.by_verdict.safe), tile("suspicious", "suspicious", s.by_verdict.suspicious),
      tile("malicious", "malicious", s.by_verdict.malicious), tile("", "avg risk", s.average_risk_score));
    $("chart").replaceChildren(s.total_analyses ? barChart(s.risk_distribution) : el("div", { class: "empty", text: "No analyses yet. Run one on the Analyse page." }));
    const top = $("top"); top.replaceChildren();
    const mx = Math.max(1, ...s.top_indicators.map((t) => t.count));
    if (!s.top_indicators.length) top.append(el("div", { class: "empty", text: "No indicators recorded yet." }));
    for (const t of s.top_indicators) top.append(el("div", { class: "toprow" }, el("span", { text: t.indicator }), el("span", { class: "n", text: String(t.count) }), el("div", { class: "bar" }, el("i", { style: `width:${(t.count / mx) * 100}%` }))));
    await loadHistory();
  } catch (e) { derr.textContent = "Could not load stats: " + e.message; derr.hidden = false; }
}

async function loadHistory() {
  const v = $("hist-filter").value;
  const rows = await api("/history?limit=50" + (v ? "&verdict=" + v : ""));
  const box = $("history"); box.replaceChildren();
  if (!rows.length) { box.append(el("div", { class: "empty", text: "No history yet." })); return; }
  const tbody = el("tbody");
  for (const r of rows) {
    const tr = el("tr", { class: "click", tabindex: "0", "data-id": r.id },
      el("td", { text: "#" + r.id }), el("td", { text: r.created_at.replace("T", " ").replace(/\+.*$/, "") }), el("td", { text: r.input_type }),
      el("td", {}, el("span", { class: "pill " + r.verdict, text: r.verdict })), el("td", { text: String(r.risk_score) }), el("td", { class: "pre", text: r.input_preview }));
    const open = () => { tbody.querySelectorAll(".sel").forEach((x) => x.classList.remove("sel")); tr.classList.add("sel"); openEntry(r.id); };
    tr.onclick = open;
    tr.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } };
    tbody.append(tr);
  }
  box.append(el("table", { class: "hist" }, el("thead", {}, el("tr", {}, ...["id", "when (UTC)", "type", "verdict", "score", "input"].map((h) => el("th", { text: h })))), tbody));
}
$("hist-filter").onchange = () => loadHistory().catch((e) => { $("dash-error").textContent = e.message; $("dash-error").hidden = false; });

async function openEntry(id) {
  const body = $("detail-body");
  try {
    await i18nReady;
    const e = await api("/history/" + id);
    const r = e.result;
    $("detail-id").textContent = "#" + id;
    body.replaceChildren(
      el("div", { class: "verdict-row" },
        el("div", { class: "verdict " + r.verdict }, el("div", { class: "label", text: r.verdict }), el("div", { class: "tech", text: `score ${r.risk_score}/100 \u00b7 ${r.input_type}` }), el("div", { class: "headline", text: (VERDICT[r.verdict] || VERDICT.safe).headline }), el("div", { class: "sub", text: e.created_at })),
        el("div", {}, (() => { const b = el("button", { type: "button", class: "report-btn", lang, text: T("download_report", "Download report") }); b.onclick = () => openReport(id); return b; })())),
      el("section", { id: "detail-advice", class: "advice", hidden: "" }, el("h2", { class: "cap", id: "detail-advice-h", text: "What should I do?" }), el("ul", { id: "detail-advice-list" })),
      el("pre", { class: "highlight", id: "detail-hl" }), el("div", { id: "detail-findings" }));
    renderAdvice($("detail-advice"), $("detail-advice-list"), r, $("detail-advice-h"));
    $("detail-hl").className = "highlight " + r.verdict;
    renderHighlight($("detail-hl"), r.highlighted_text);
    renderFindings($("detail-findings"), r.findings);
  } catch (err) { $("detail-id").textContent = "#" + id; body.replaceChildren(el("div", { class: "error", text: "Could not load entry: " + err.message })); }
  $("detail").hidden = false;
  $("detail").scrollIntoView({ behavior: "smooth", block: "nearest" });
}
$("detail-close").onclick = () => { $("detail").hidden = true; };
$("refresh").onclick = loadDashboard;

/* ---------- clear history (modal, type CLEAR to confirm) ---------- */
let lastFocus = null, noticeTimer = null;
function closeModal() { $("modal").hidden = true; if (lastFocus) lastFocus.focus(); }
async function openModal() {
  lastFocus = document.activeElement;
  $("modal-error").hidden = true;
  $("modal-input").value = "";
  $("modal-delete").disabled = true;
  let n = "all";
  try { n = (await api("/stats")).total_analyses; } catch (_) {}
  $("modal-desc").textContent = n === "all"
    ? "This will permanently delete all saved analyses. It cannot be undone."
    : `This will permanently delete ${n} ${n === 1 ? "analysis" : "analyses"}. It cannot be undone.`;
  $("modal").hidden = false;
  $("modal-input").focus();
}
$("clear-btn").onclick = openModal;
$("modal-cancel").onclick = closeModal;
$("modal").addEventListener("mousedown", (e) => { if (e.target === $("modal")) closeModal(); });
$("modal-input").addEventListener("input", () => { $("modal-delete").disabled = $("modal-input").value !== "CLEAR"; });
$("modal-input").addEventListener("keydown", (e) => { if (e.key === "Enter" && !$("modal-delete").disabled) $("modal-delete").click(); });
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("modal").hidden) closeModal();
  if (e.key === "Tab" && !$("modal").hidden) { // keep focus inside the dialog
    const f = [...$("modal").querySelectorAll("input, button:not(:disabled)")];
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
});
$("modal-delete").onclick = async () => {
  if ($("modal-input").value !== "CLEAR") return;
  $("modal-delete").disabled = true;
  try {
    const r = await api("/history?confirm=CLEAR", { method: "DELETE" });
    closeModal();
    $("detail").hidden = true;
    await loadDashboard();
    const note = $("notice");
    note.textContent = `History cleared (${r.deleted} ${r.deleted === 1 ? "analysis" : "analyses"} deleted)`;
    note.hidden = false;
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => { note.hidden = true; }, 6000);
  } catch (e) {
    $("modal-error").textContent = "Could not clear history: " + e.message;
    $("modal-error").hidden = false;
    $("modal-delete").disabled = $("modal-input").value !== "CLEAR";
  }
};
